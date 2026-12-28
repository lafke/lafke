package collector

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"maps"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/rpmdb"
	"github.com/lafke/lafke/internal/host/system"
)

// maxDatabase bounds the rpm database, which is read in place.
const maxDatabase = 1 << 30

var errDatabaseFormat = errors.New("this rpm database format (Berkeley DB) is not read")

// rpmPackages reads the rpm database of an image directly, never running rpm on it.
func rpmPackages(env system.Env, dir string, inv *inventory.Inventory) ([]rpmdb.Package, error) {
	name, read := path.Join(dir, "rpmdb.sqlite"), rpmdb.Read
	f, err := env.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		// SUSE uses rpm's ndb format.
		name, read = path.Join(dir, "Packages.db"), rpmdb.ReadNDB
		f, err = env.Open(name)
	}
	if errors.Is(err, fs.ErrNotExist) {
		if env.Exists(path.Join(dir, "Packages")) {
			return nil, errDatabaseFormat
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	r, ok := f.(io.ReaderAt)
	if !ok || info.Size() > maxDatabase {
		return nil, errors.New("the rpm database cannot be read in place or is too large")
	}
	if wal, err := env.Stat(name + "-wal"); err == nil && wal.Size() > 0 && inv != nil {
		inv.Record("rpm", inventory.StatusUnchecked, "the database has a write-ahead log that is not read, so recent changes may be missing")
	}
	return read(r, info.Size())
}

func readImageRPM(env system.Env, dir string, inv *inventory.Inventory) error {
	packages, err := rpmPackages(env, dir, inv)
	for _, p := range packages {
		if p.Name == "gpg-pubkey" {
			continue
		}
		rpmComponent(inv, p.Name, p.Epoch, p.Version+"-"+p.Release, p.Arch, p.Vendor, p.SourceRPM, p.License)
	}
	return err
}

// Owned lists the files that the image's operating system packages installed. Their
// versions are the distribution's, with its backported fixes, so what they contain
// must not be judged by upstream advisories.
func Owned(ctx context.Context, env system.Env) []string {
	return slices.Sorted(maps.Keys(PackageFiles(ctx, env)))
}

// PackageFiles maps each file an operating system package installed to the
// package's name. It is empty where no file list can be read.
func PackageFiles(_ context.Context, env system.Env) map[string]string {
	out := map[string]string{}
	add := func(name, pkg string) {
		if name != "" {
			out[path.Clean("/"+name)] = pkg
		}
	}
	lines := func(name string, f func(string)) {
		raw, err := env.ReadFile(name)
		if err != nil {
			return
		}
		for line := range strings.Lines(string(raw)) {
			f(strings.TrimRight(line, "\r\n"))
		}
	}
	for _, list := range env.Glob("/var/lib/dpkg/info/*.list") {
		// "name.list", or "name:arch.list" for a co-installable package.
		pkg, _, _ := strings.Cut(strings.TrimSuffix(path.Base(filepath.ToSlash(list)), ".list"), ":")
		lines(list, func(l string) { add(l, pkg) })
	}
	// Distroless images record files with their checksums instead.
	for _, sums := range env.Glob("/var/lib/dpkg/status.d/*.md5sums") {
		pkg := strings.TrimSuffix(path.Base(filepath.ToSlash(sums)), ".md5sums")
		lines(sums, func(l string) {
			if _, name, ok := strings.Cut(l, "  "); ok {
				add(name, pkg)
			}
		})
	}
	dir, pkg := "", ""
	lines("/lib/apk/db/installed", func(l string) {
		if v, ok := strings.CutPrefix(l, "P:"); ok {
			pkg = v
		} else if v, ok := strings.CutPrefix(l, "F:"); ok {
			dir = v
		} else if v, ok := strings.CutPrefix(l, "R:"); ok {
			add(path.Join(dir, v), pkg)
		}
	})
	for _, list := range env.Glob("/var/lib/pacman/local/*/files") {
		// The directory is name-version-release.
		name := path.Base(path.Dir(filepath.ToSlash(list)))
		for range 2 {
			if i := strings.LastIndex(name, "-"); i > 0 {
				name = name[:i]
			}
		}
		lines(list, func(l string) { add(l, name) })
	}
	for _, d := range []string{"/var/lib/rpm", "/usr/lib/sysimage/rpm"} {
		// A database that cannot be read is reported when packages are collected.
		if packages, err := rpmPackages(env, d, nil); err == nil && len(packages) > 0 {
			for _, p := range packages {
				for _, f := range p.Files {
					add(f, p.Name)
				}
			}
			break
		}
	}
	return out
}

// runtimes are the files upstream images leave that state a runtime's version.
var runtimes = []struct {
	name, glob string
	version    *regexp.Regexp
}{
	{"python", "/usr/local/include/python3*/patchlevel.h", regexp.MustCompile(`#define PY_VERSION\s+"([0-9][^"+]*)`)},
	{"node", "/usr/local/include/node/node_version.h", regexp.MustCompile(`(?s)#define NODE_MAJOR_VERSION (\d+).*?#define NODE_MINOR_VERSION (\d+).*?#define NODE_PATCH_VERSION (\d+)`)},
	{"go", "/usr/local/go/VERSION", regexp.MustCompile(`\Ago(\d+\.\d+(?:\.\d+)?)`)},
	{"php", "/usr/local/include/php/main/php_version.h", regexp.MustCompile(`#define PHP_VERSION "([0-9][^"]*)`)},
	{"java", "/opt/java/openjdk/release", regexp.MustCompile(`(?m)^JAVA_VERSION="([^"]+)`)},
}

// Runtimes finds language runtimes installed outside the package manager, from the
// version files they ship. Nothing is executed.
func Runtimes(env system.Env, inv *inventory.Inventory) {
	for _, r := range runtimes {
		for _, file := range env.Glob(r.glob) {
			raw, err := env.ReadFile(file)
			if err != nil {
				inv.Record("runtimes", inventory.StatusFailed, "cannot read "+file)
				continue
			}
			m := r.version.FindSubmatch(raw)
			if m == nil {
				inv.Record("runtimes", inventory.StatusUnchecked, "no version found in "+file)
				continue
			}
			var parts []string
			for _, p := range m[1:] {
				parts = append(parts, string(p))
			}
			inv.Components = append(inv.Components, inventory.Component{
				Kind: inventory.KindTool, Ecosystem: "tool", Name: r.name, Version: strings.Join(parts, "."),
				Origin: "upstream image", Evidence: "version file", Paths: []string{file},
			})
		}
	}
}

// distrolessStatus joins the stanzas that distroless images keep one per file.
func distrolessStatus(env system.Env) ([]byte, error) {
	entries, err := env.ReadDir("/var/lib/dpkg/status.d")
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".md5sums") {
			continue
		}
		raw, err := env.ReadFile(path.Join("/var/lib/dpkg/status.d", e.Name()))
		if err != nil {
			return nil, err
		}
		out = append(append(out, raw...), '\n', '\n')
	}
	return out, nil
}
