package collector

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/system"
)

type tool struct {
	name string
	// file matches the program's base name, without a Windows extension.
	file    *regexp.Regexp
	args    []string
	version *regexp.Regexp
}

func named(pattern string) *regexp.Regexp { return regexp.MustCompile(`^(?:` + pattern + `)$`) }

var tools = []tool{
	{"node", named(`node`), []string{"--version"}, regexp.MustCompile(`(?m)^v(\d+\.\d+\.\d+[\w.\-]*)`)},
	{"npm", named(`npm`), []string{"--version"}, regexp.MustCompile(`(?m)^(\d+\.\d+\.\d+[\w.\-]*)`)},
	{"pnpm", named(`pnpm`), []string{"--version"}, regexp.MustCompile(`(?m)^(\d+\.\d+\.\d+[\w.\-]*)`)},
	{"yarn", named(`yarn`), []string{"--version"}, regexp.MustCompile(`(?m)^(\d+\.\d+\.\d+[\w.\-]*)`)},
	{"bun", named(`bun`), []string{"--version"}, regexp.MustCompile(`(?m)^(\d+\.\d+\.\d+[\w.\-]*)`)},
	{"deno", named(`deno`), []string{"--version"}, regexp.MustCompile(`(?m)^deno (\d+\.\d+\.\d+[\w.\-]*)`)},
	{"python", named(`python|python3(\.\d+)?`), []string{"--version"}, regexp.MustCompile(`(?m)^Python (\d+\.\d+\.\d+[\w]*)`)},
	{"go", named(`go`), []string{"version"}, regexp.MustCompile(`(?m)^go version go(\d+\.\d+(?:\.\d+)?(?:(?:rc|beta)\d+)?)`)},
	{"rustc", named(`rustc`), []string{"--version"}, regexp.MustCompile(`(?m)^rustc (\d+\.\d+\.\d+[\w.\-]*)`)},
	{"cargo", named(`cargo`), []string{"--version"}, regexp.MustCompile(`(?m)^cargo (\d+\.\d+\.\d+[\w.\-]*)`)},
	{"java", named(`java`), []string{"-version"}, regexp.MustCompile(`version "([\d._+\-]+)`)},
	{"ruby", named(`ruby`), []string{"--version"}, regexp.MustCompile(`(?m)^ruby (\d+\.\d+\.\d+)`)},
	{"php", named(`php`), []string{"--version"}, regexp.MustCompile(`(?m)^PHP (\d+\.\d+\.\d+)`)},
	{"dotnet", named(`dotnet`), []string{"--list-runtimes"}, regexp.MustCompile(`(?m)^Microsoft\.(NETCore|AspNetCore)\.App (\d+\.\d+\.\d+[\w.\-]*)`)},
	{"git", named(`git`), []string{"--version"}, regexp.MustCompile(`(?m)^git version (\d+\.\d+\.\d+)`)},
	{"openssh", named(`ssh`), []string{"-V"}, regexp.MustCompile(`OpenSSH_(?:for_Windows_)?(\d+\.\d+(?:p\d+)?)`)},
	{"openssl", named(`openssl`), []string{"version"}, regexp.MustCompile(`(?m)^(?:OpenSSL|LibreSSL) (\d+\.\d+\.\d+[a-z]?)`)},
	{"docker", named(`docker`), []string{"--version"}, regexp.MustCompile(`Docker version (\d+\.\d+\.\d+[\w.\-]*)`)},
	{"gh", named(`gh`), []string{"--version"}, regexp.MustCompile(`(?m)^gh version (\d+\.\d+\.\d+)`)},
	{"kubectl", named(`kubectl`), []string{"version", "--client"}, regexp.MustCompile(`Client Version: v(\d+\.\d+\.\d+[\w.\-+]*)`)},
	{"terraform", named(`terraform`), []string{"--version"}, regexp.MustCompile(`(?m)^Terraform v(\d+\.\d+\.\d+[\w.\-]*)`)},
}

// managers are the places version managers keep every installed version, which is more
// than the one currently on PATH.
var managers = []struct{ name, pattern string }{
	{"mise", ".local/share/mise/installs/*/*/bin"},
	{"mise", ".local/share/mise/installs/*/*"},
	{"nvm", ".nvm/versions/node/*/bin"},
	{"pyenv", ".pyenv/versions/*/bin"},
	{"rbenv", ".rbenv/versions/*/bin"},
	{"asdf", ".asdf/installs/*/*/bin"},
	{"rustup", ".rustup/toolchains/*/bin"},
	{"sdkman", ".sdkman/candidates/java/*/bin"},
	{"volta", ".volta/tools/image/node/*/bin"},
	{"cargo", ".cargo/bin"},
	{"bun", ".bun/bin"},
	{"deno", ".deno/bin"},
}

type candidate struct {
	tool       tool
	path, real string
}

// searchDirs lists where programs are looked for.
func searchDirs(env system.Env) []string {
	dirs := slices.Clone(env.Path)
	if env.GOOS != "windows" {
		dirs = append(dirs, env.Glob("/usr/local/go*/bin")...)
		if env.GOOS == "darwin" {
			dirs = append(dirs, "/opt/homebrew/bin", "/usr/local/bin")
		}
	}
	if env.Home != "" {
		for _, m := range managers {
			dirs = append(dirs, env.Glob(filepath.ToSlash(env.Home)+"/"+m.pattern)...)
		}
	}
	var out []string
	for _, d := range dirs {
		slash := filepath.ToSlash(d)
		switch {
		// Shims only forward to a version that is listed directly.
		case strings.Contains(slash, "/shims"):
		// Store aliases open the Microsoft Store when run.
		case strings.Contains(slash, "/WindowsApps"):
		// Apple's stubs open an installer dialog, and Apple updates them with macOS.
		case env.GOOS == "darwin" && (slash == "/usr/bin" || slash == "/bin" || slash == "/usr/sbin"):
		case !slices.Contains(out, d):
			out = append(out, d)
		}
	}
	return out
}

// Tools finds developer tools and their versions, every installed copy of each.
func Tools(ctx context.Context, env system.Env, inv *inventory.Inventory) {
	var found []candidate
	seen := map[string]bool{}
	writable := 0
	for _, dir := range searchDirs(env) {
		entries, err := env.ReadDir(dir)
		if err != nil {
			continue
		}
		// Running a program from a directory anyone may write to would run whatever
		// another user put there.
		if info, err := env.Stat(dir); err == nil && env.GOOS != "windows" && info.Mode()&0o002 != 0 && info.Mode()&fs.ModeSticky == 0 {
			writable++
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if env.GOOS == "windows" {
				ext := strings.ToLower(filepath.Ext(name))
				if ext != ".exe" && ext != ".cmd" {
					continue
				}
				name = strings.ToLower(name[:len(name)-len(ext)])
			}
			i := slices.IndexFunc(tools, func(t tool) bool { return t.file.MatchString(name) })
			if i < 0 {
				continue
			}
			p := filepath.Join(dir, e.Name())
			info, err := env.Stat(p)
			if err != nil || info.IsDir() || env.GOOS != "windows" && info.Mode()&0o111 == 0 {
				continue
			}
			real := env.Resolve(p)
			// A rustup or version-manager proxy answers for whatever is selected.
			if base := filepath.Base(real); base == "rustup" || base == "mise" || base == "asdf" || base == "volta-shim" {
				continue
			}
			key := tools[i].name + "\x00" + real
			if seen[key] {
				continue
			}
			seen[key] = true
			found = append(found, candidate{tools[i], p, real})
		}
	}

	owners := packageOwners(ctx, env, found)
	results := make([][]inventory.Component, len(found))
	var wg sync.WaitGroup
	limit := make(chan struct{}, 8)
	for i, c := range found {
		wg.Add(1)
		go func() {
			defer wg.Done()
			limit <- struct{}{}
			defer func() { <-limit }()
			results[i] = probe(ctx, env, inv, c, owners[c.real])
		}()
	}
	wg.Wait()

	var silent []string
	for i, r := range results {
		if r == nil {
			silent = append(silent, env.Display(found[i].path))
		}
		inv.Components = append(inv.Components, r...)
	}
	switch {
	case len(silent) > 0:
		inv.Record("developer-tools", inventory.StatusUnchecked, fmt.Sprintf("%d programs did not report a version: %s", len(silent), strings.Join(silent[:min(len(silent), 10)], ", ")))
	default:
		inv.Record("developer-tools", inventory.StatusComplete, "")
	}
	if writable > 0 {
		inv.Record("developer-tools", inventory.StatusUnchecked, fmt.Sprintf("%d world-writable search directories were not run from", writable))
	}
}

// probe finds one program's version, running it only as the last resort. nil means it
// could not be told.
func probe(ctx context.Context, env system.Env, inv *inventory.Inventory, c candidate, owner string) []inventory.Component {
	origin := originOf(env, c.real, owner)
	base := inventory.Component{Kind: inventory.KindTool, Ecosystem: "tool", Name: c.tool.name, Origin: origin,
		Paths: []string{env.Display(c.path)}}
	if version := packaged(inv, owner); owner != "" && version != "" && c.tool.name != "dotnet" {
		base.Version, base.Evidence = version, "package database ("+owner+")"
		return []inventory.Component{base}
	}
	if c.tool.name == "dotnet" {
		if list := dotnetRuntimes(env, base, c.real); len(list) > 0 {
			return list
		}
	} else if version, evidence := versionFile(env, c.tool.name, c.real); version != "" {
		base.Version, base.Evidence = version, evidence
		return []inventory.Component{base}
	}
	out, err := env.Run(ctx, c.path, c.tool.args...)
	if err != nil {
		return nil
	}
	base.Evidence = "output of " + c.tool.name + " " + strings.Join(c.tool.args, " ")
	if c.tool.name == "dotnet" {
		var list []inventory.Component
		for _, m := range c.tool.version.FindAllStringSubmatch(string(out), -1) {
			r := base
			r.Name, r.Version = "dotnet-runtime", m[2]
			if m[1] == "AspNetCore" {
				r.Name = "aspnetcore-runtime"
			}
			list = append(list, r)
		}
		return list
	}
	m := c.tool.version.FindSubmatch(out)
	if m == nil {
		return nil
	}
	base.Version = string(m[1])
	switch {
	case c.tool.name == "go":
		base.Version = goVersion(base.Version)
	case c.tool.name == "openssl" && strings.HasPrefix(string(out), "LibreSSL"):
		base.Name = "libressl"
	}
	return []inventory.Component{base}
}

var goPre = regexp.MustCompile(`^(\d+\.\d+)(\.\d+)?(?:(rc|beta)(\d+))?$`)

// goVersion writes a Go release the way Go's advisories do: 1.27rc1 is 1.27.0-rc.1.
func goVersion(v string) string {
	m := goPre.FindStringSubmatch(v)
	if m == nil {
		return v
	}
	patch := m[2]
	if patch == "" {
		patch = ".0"
	}
	if m[3] != "" {
		return m[1] + patch + "-" + m[3] + "." + m[4]
	}
	return m[1] + patch
}

func originOf(env system.Env, real, owner string) string {
	slash := filepath.ToSlash(real)
	if owner != "" {
		return inventory.SystemOrigin + owner
	}
	if env.Home != "" {
		home := filepath.ToSlash(env.Resolve(env.Home))
		for _, m := range managers {
			prefix, _, _ := strings.Cut(m.pattern, "/*")
			if strings.HasPrefix(slash, home+"/"+prefix+"/") {
				return "version-manager:" + m.name
			}
		}
	}
	if strings.Contains(slash, "/Cellar/") || strings.Contains(slash, "/homebrew/") {
		return "homebrew"
	}
	// A file in a distribution's directory with no known owner may still carry
	// backported fixes, so upstream advisories are not applied to it.
	if env.GOOS == "linux" && (strings.HasPrefix(slash, "/usr/bin/") || strings.HasPrefix(slash, "/bin/") || strings.HasPrefix(slash, "/usr/lib/") || strings.HasPrefix(slash, "/usr/sbin/")) {
		return inventory.SystemOrigin + "unknown"
	}
	return "manual"
}

// packageOwners finds which distribution package installed each program.
func packageOwners(ctx context.Context, env system.Env, found []candidate) map[string]string {
	owners := map[string]string{}
	if env.GOOS != "linux" {
		return owners
	}
	// Package lists may name a file by either side of the merged /usr.
	wanted := map[string]string{}
	for _, c := range found {
		p := filepath.ToSlash(c.real)
		wanted[p] = c.real
		if rest, ok := strings.CutPrefix(p, "/usr/"); ok {
			wanted["/"+rest] = c.real
		} else {
			wanted["/usr"+p] = c.real
		}
	}
	take := func(file, pkg string) {
		if real, ok := wanted[file]; ok {
			owners[real] = pkg
		}
	}
	for _, list := range env.Glob("/var/lib/dpkg/info/*.list") {
		raw, err := env.ReadFile(list)
		if err != nil {
			continue
		}
		pkg, _, _ := strings.Cut(strings.TrimSuffix(filepath.Base(list), ".list"), ":")
		for line := range strings.Lines(string(raw)) {
			take(strings.TrimRight(line, "\n"), pkg)
		}
	}
	if raw, err := env.ReadFile("/lib/apk/db/installed"); err == nil {
		pkg, dir := "", ""
		for line := range strings.Lines(string(raw)) {
			k, v, _ := strings.Cut(strings.TrimRight(line, "\n"), ":")
			switch k {
			case "P":
				pkg = v
			case "F":
				dir = v
			case "R":
				take("/"+path.Join(dir, v), pkg)
			}
		}
	}
	for _, list := range env.Glob("/var/lib/pacman/local/*/files") {
		raw, err := env.ReadFile(list)
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(raw)) {
			take("/"+strings.TrimRight(line, "\n"), filepath.Base(filepath.Dir(list)))
		}
	}
	if env.Exists("/var/lib/rpm") || env.Exists("/usr/lib/sysimage/rpm") {
		for _, c := range found {
			if owners[c.real] == "" {
				if out, err := env.Run(ctx, "rpm", "-qf", "--qf", "%{NAME}", c.real); err == nil {
					owners[c.real] = strings.TrimSpace(string(out))
				}
			}
		}
	}
	return owners
}
