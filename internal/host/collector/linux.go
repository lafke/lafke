package collector

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/system"
)

func collectLinux(ctx context.Context, env system.Env, inv *inventory.Inventory) {
	readOSRelease(env, inv)
	inv.OS.Container = env.Image != nil || env.Exists("/.dockerenv") || env.Exists("/run/.containerenv")
	// An image has no running kernel: it uses the one of whatever host runs it.
	if env.Image == nil {
		if raw, err := env.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
			inv.OS.Kernel = strings.TrimSpace(string(raw))
		} else {
			inv.Record("kernel", inventory.StatusFailed, "cannot read the kernel release")
		}
	}

	found := false
	for _, m := range []struct {
		name, marker string
		read         func(context.Context, system.Env, *inventory.Inventory) error
	}{
		{"dpkg", "/var/lib/dpkg/status", readDpkg},
		{"dpkg", "/var/lib/dpkg/status.d", readDpkg},
		{"apk", "/lib/apk/db/installed", readApk},
		{"pacman", "/var/lib/pacman/local", readPacman},
		{"rpm", "/var/lib/rpm", readRPM},
		{"rpm", "/usr/lib/sysimage/rpm", readRPM},
	} {
		// dpkg is read once, from either of its layouts.
		if !env.Exists(m.marker) || (m.name == "rpm" && found) || m.marker == "/var/lib/dpkg/status.d" && env.Exists("/var/lib/dpkg/status") {
			continue
		}
		before := len(inv.Components)
		read := m.read
		if m.name == "rpm" && env.Image != nil {
			read = func(_ context.Context, env system.Env, inv *inventory.Inventory) error {
				return readImageRPM(env, m.marker, inv)
			}
		}
		if err := read(ctx, env, inv); err != nil {
			inv.Record(m.name, inventory.StatusFailed, "cannot read the package database: "+reason(err))
			found = true
			continue
		}
		// Debian hosts often have the rpm tool installed with an empty database.
		if len(inv.Components) > before {
			inv.Record(m.name, inventory.StatusComplete, "")
			found = true
		}
	}
	if !found {
		inv.Record("system-packages", inventory.StatusUnchecked, "no supported package database found (dpkg, rpm, apk, pacman)")
	}
}

// reason describes an error without the paths or command output it may carry.
func reason(err error) string {
	switch {
	case errors.Is(err, errDatabaseFormat):
		return err.Error()
	case system.Denied(err):
		return "permission denied"
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, system.ErrNotFound):
		return "not found"
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	}
	return "unreadable or unexpected format"
}

func readOSRelease(env system.Env, inv *inventory.Inventory) {
	raw, err := env.ReadFile("/etc/os-release")
	if err != nil {
		raw, err = env.ReadFile("/usr/lib/os-release")
	}
	if err != nil {
		inv.Record("os", inventory.StatusFailed, "cannot read os-release: "+reason(err))
		return
	}
	v := map[string]string{}
	for line := range strings.Lines(string(raw)) {
		k, val, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && !strings.HasPrefix(k, "#") {
			v[k] = strings.Trim(val, `"'`)
		}
	}
	o := &inv.OS
	o.ID, o.IDLike, o.Name = strings.ToLower(v["ID"]), v["ID_LIKE"], v["PRETTY_NAME"]
	o.Version, o.Codename = v["VERSION_ID"], v["VERSION_CODENAME"]
	inv.Record("os", inventory.StatusComplete, "")
}

// stanzas calls f for each blank-line separated block of "Key: value" or "K:value" lines.
func stanzas(raw []byte, f func(map[string]string)) error {
	s := bufio.NewScanner(bytes.NewReader(raw))
	s.Buffer(make([]byte, 1<<20), 16<<20)
	cur := map[string]string{}
	flush := func() {
		if len(cur) > 0 {
			f(cur)
			cur = map[string]string{}
		}
	}
	for s.Scan() {
		line := s.Text()
		switch {
		case line == "":
			flush()
		case line[0] == ' ' || line[0] == '\t':
		default:
			if k, v, ok := strings.Cut(line, ":"); ok {
				cur[k] = strings.TrimSpace(v)
			}
		}
	}
	flush()
	return s.Err()
}

func readDpkg(_ context.Context, env system.Env, inv *inventory.Inventory) error {
	raw, err := env.ReadFile("/var/lib/dpkg/status")
	if errors.Is(err, fs.ErrNotExist) {
		raw, err = distrolessStatus(env)
	}
	if err != nil {
		return err
	}
	foreign := foreignPackages(env, inv)
	return stanzas(raw, func(p map[string]string) {
		// The per-package files of distroless images have no Status line.
		if p["Status"] != "" && !strings.HasSuffix(p["Status"], " installed") || p["Package"] == "" || p["Version"] == "" {
			return
		}
		c := inventory.Component{
			Kind: inventory.KindPackage, Ecosystem: "deb", Name: p["Package"], Version: p["Version"],
			Arch: p["Architecture"], Origin: "distribution", Evidence: "dpkg status database",
		}
		c.Source, c.SourceVersion = c.Name, c.Version
		// "Source: name" or "Source: name (version)" when the two differ.
		if src := p["Source"]; src != "" {
			name, ver, ok := strings.Cut(src, " (")
			c.Source = name
			if ok {
				c.SourceVersion = strings.TrimSuffix(ver, ")")
			}
		}
		kernelPackage(&c, inv.OS)
		c.Foreign = foreign[c.Name+"="+c.Version]
		inv.Components = append(inv.Components, c)
	})
}

// kernelPackage maps a signed kernel image to the source package advisories name. The
// signed source has its own version numbers, so the binary version is the kernel's.
func kernelPackage(c *inventory.Component, o inventory.OS) {
	if !strings.HasPrefix(c.Name, "linux-image-") {
		return
	}
	if rest, ok := strings.CutPrefix(c.Source, "linux-signed"); ok {
		flavour := strings.TrimPrefix(rest, "-")
		switch {
		case o.ID == "debian" || flavour == "":
			c.Source = "linux"
		default:
			c.Source = "linux-" + flavour
		}
		c.SourceVersion = c.Version
	}
	c.Running = !o.Container && o.Kernel != "" && (c.Name == "linux-image-"+o.Kernel || c.Name == "linux-image-unsigned-"+o.Kernel)
}

// foreignPackages lists name=version pairs that apt's indexes show coming from a
// repository other than the distribution's, such as a vendor's own apt repository.
func foreignPackages(env system.Env, inv *inventory.Inventory) map[string]bool {
	const dir = "/var/lib/apt/lists"
	out := map[string]bool{}
	// Without the indexes a vendor's package cannot be told from the distribution's.
	const unknownOrigins = "apt has no package indexes, so packages from third-party repositories are matched as distribution packages"
	entries, err := env.ReadDir(dir)
	if err != nil {
		inv.Record("package-origins", inventory.StatusUnchecked, unknownOrigins)
		return out
	}
	var prefixes []string
	releases := 0
	for _, e := range entries {
		name := e.Name()
		prefix, ok := strings.CutSuffix(name, "InRelease")
		if !ok {
			prefix, ok = strings.CutSuffix(name, "Release")
		}
		if !ok {
			continue
		}
		raw, err := env.ReadFile(path.Join(dir, name))
		if err != nil {
			continue
		}
		releases++
		origin := ""
		for line := range strings.Lines(string(raw)) {
			if v, ok := strings.CutPrefix(line, "Origin:"); ok {
				origin = strings.ToLower(strings.TrimSpace(v))
				break
			}
		}
		if !strings.HasPrefix(origin, "debian") && !strings.HasPrefix(origin, "ubuntu") {
			prefixes = append(prefixes, prefix)
		}
	}
	if releases == 0 {
		inv.Record("package-origins", inventory.StatusUnchecked, unknownOrigins)
	}
	unreadable := false
	for _, e := range entries {
		name := e.Name()
		i := strings.LastIndex(name, "Packages")
		if i < 0 {
			continue
		}
		for _, p := range prefixes {
			if !strings.HasPrefix(name, p) {
				continue
			}
			if name[i:] != "Packages" {
				unreadable = true
				break
			}
			raw, err := env.ReadFile(path.Join(dir, name))
			if err != nil || stanzas(raw, func(s map[string]string) { out[s["Package"]+"="+s["Version"]] = true }) != nil {
				unreadable = true
			}
			break
		}
	}
	if unreadable {
		inv.Record("package-origins", inventory.StatusUnchecked, "a third-party apt index is compressed or unreadable, so some of its packages may be matched as distribution packages")
	}
	return out
}

func readApk(_ context.Context, env system.Env, inv *inventory.Inventory) error {
	raw, err := env.ReadFile("/lib/apk/db/installed")
	if err != nil {
		return err
	}
	return stanzas(raw, func(p map[string]string) {
		if p["P"] == "" || p["V"] == "" {
			return
		}
		c := inventory.Component{
			Kind: inventory.KindPackage, Ecosystem: "apk", Name: p["P"], Version: p["V"], Arch: p["A"], License: p["L"],
			Source: p["o"], SourceVersion: p["V"], Origin: "distribution", Evidence: "apk installed database",
		}
		inv.Components = append(inv.Components, c)
	})
}

func readPacman(_ context.Context, env system.Env, inv *inventory.Inventory) error {
	const dir = "/var/lib/pacman/local"
	entries, err := env.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		raw, err := env.ReadFile(path.Join(dir, e.Name(), "desc"))
		if err != nil {
			return err
		}
		v, key := map[string]string{}, ""
		for line := range strings.Lines(string(raw)) {
			line = strings.TrimSpace(line)
			switch {
			case line == "":
				key = ""
			case len(line) > 1 && line[0] == '%' && line[len(line)-1] == '%':
				key = strings.Trim(line, "%")
			case key != "" && v[key] == "":
				v[key] = line
			}
		}
		if v["NAME"] == "" || v["VERSION"] == "" {
			return errors.New("package without a name or version")
		}
		inv.Components = append(inv.Components, inventory.Component{
			Kind: inventory.KindPackage, Ecosystem: "alpm", Name: v["NAME"], Version: v["VERSION"], Arch: v["ARCH"],
			Source: v["BASE"], SourceVersion: v["VERSION"], Origin: "distribution", Evidence: "pacman local database",
		})
	}
	return nil
}

// rpmVendors are the RPM VENDOR values each distribution stamps on its own packages.
var rpmVendors = map[string][]string{
	"almalinux":           {"almalinux"},
	"rocky":               {"rocky", "rocky enterprise software foundation"},
	"rhel":                {"red hat, inc."},
	"fedora":              {"fedora project"},
	"centos":              {"centos"},
	"opensuse-leap":       {"opensuse", "suse llc"},
	"opensuse-tumbleweed": {"opensuse", "suse llc"},
	"sles":                {"suse llc"},
}

// vendorOf reports whether a package was built by the distribution that is running. A
// package built by another one, even a closely related one, is not described by its
// advisories. A distribution lafke does not know keeps every package.
func vendorOf(distro, vendor string) bool {
	known, ok := rpmVendors[distro]
	if !ok {
		return true
	}
	vendor = strings.ToLower(strings.TrimSpace(vendor))
	return slices.ContainsFunc(known, func(k string) bool { return vendor == k || strings.HasPrefix(vendor, k+" ") })
}

// rpm databases are binary, so rpm itself reads them.
func readRPM(ctx context.Context, env system.Env, inv *inventory.Inventory) error {
	out, err := env.Run(ctx, "rpm", "-qa", "--qf", `%{NAME}\t%{EPOCH}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\t%{SOURCERPM}\t%{LICENSE}\n`)
	if err != nil {
		return err
	}
	for line := range strings.Lines(string(out)) {
		f := strings.Split(strings.TrimRight(line, "\n"), "\t")
		if len(f) != 7 || f[0] == "gpg-pubkey" {
			continue
		}
		epoch, _ := strconv.Atoi(f[1])
		rpmComponent(inv, f[0], epoch, f[2], f[3], f[4], f[5], f[6])
	}
	return nil
}

// runningKernel reports whether an rpm package is the image of the running kernel.
func runningKernel(name, version, arch, release string) bool {
	switch name {
	case "kernel", "kernel-core":
		return release == version+"."+arch
	case "kernel-rt-core":
		return release == version+"."+arch+"+rt"
	case "kernel-default", "kernel-rt", "kernel-64kb":
		// SUSE names the flavor in the release and adds a rebuild number to the package.
		base, ok := strings.CutSuffix(release, "-"+strings.TrimPrefix(name, "kernel-"))
		return ok && base != "" && strings.HasPrefix(version, base+".")
	}
	return false
}

// sourceName is the package name in a source rpm's name-version-release.src.rpm.
func sourceName(file string) string {
	base, ok := strings.CutSuffix(file, ".src.rpm")
	if !ok {
		base, ok = strings.CutSuffix(file, ".nosrc.rpm")
	}
	for range 2 {
		i := strings.LastIndexByte(base, '-')
		if !ok || i < 1 {
			return ""
		}
		base = base[:i]
	}
	return base
}

func rpmComponent(inv *inventory.Inventory, name string, epoch int, version, arch, vendor, sourceRPM, license string) {
	// A container runs its host's kernel, whatever packages it holds itself.
	running := !inv.OS.Container && runningKernel(name, version, arch, inv.OS.Kernel)
	if epoch != 0 {
		version = strconv.Itoa(epoch) + ":" + version
	}
	// AlmaLinux and Rocky advisories name binary packages, not source packages.
	inv.Components = append(inv.Components, inventory.Component{
		Kind: inventory.KindPackage, Ecosystem: "rpm", Name: name, Version: version, Arch: arch,
		Source: name, SourceVersion: version, Origin: "distribution", Evidence: "rpm database",
		BuildSource: sourceName(sourceRPM), Running: running, License: license,
		Foreign: !vendorOf(inv.OS.ID, vendor),
	})
}
