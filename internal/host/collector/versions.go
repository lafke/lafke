package collector

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/system"
)

// A program is run for its version only when neither the package database nor a file of
// its installation states it.

var upstreamVersion = regexp.MustCompile(`^\d+(?:\.\d+)*(?:p\d+|[a-z])?`)

// packaged is the upstream version of the distribution package that installed a
// program. Upstream advisories are never applied to such a program, so the version is
// only informational.
func packaged(inv *inventory.Inventory, owner string) string {
	for _, c := range inv.Components {
		if c.Kind == inventory.KindPackage && c.Name == owner {
			v := c.Version
			if _, rest, found := strings.Cut(v, ":"); found {
				v = rest
			}
			return upstreamVersion.FindString(v)
		}
	}
	return ""
}

var (
	nodeMacro   = regexp.MustCompile(`(?m)^#define NODE_(MAJOR|MINOR|PATCH)_VERSION\s+(\d+)`)
	pythonMacro = regexp.MustCompile(`(?m)^#define PY_VERSION\s+"(\d+\.\d+\.\d+[\w]*)`)
	javaRelease = regexp.MustCompile(`(?m)^JAVA_VERSION="([\d._+\-]+)"`)
	rustRelease = regexp.MustCompile(`(?m)^\[pkg\.rustc\]\s*\nversion = "(\d+\.\d+\.\d+[\w.\-]*)`)
	// Version managers and Homebrew keep each release in a directory named after it. A
	// partial name such as 1.4 is an alias, so only a full version counts.
	installDir = regexp.MustCompile(`/(?:mise/installs|\.asdf/installs|Cellar)/([^/]+)/(\d+\.\d+\.\d+)/`)
)

// versionFile reads the version an installation records about itself, and says where.
func versionFile(env system.Env, tool, real string) (version, evidence string) {
	bin := filepath.Dir(real)
	root := filepath.Dir(bin)
	read := func(path string) string {
		raw, err := env.ReadFile(path)
		if err != nil {
			return ""
		}
		return string(raw)
	}
	switch tool {
	case "go":
		first, _, _ := strings.Cut(read(filepath.Join(root, "VERSION")), "\n")
		if v, ok := strings.CutPrefix(strings.TrimSpace(first), "go"); ok {
			return goVersion(v), "GOROOT VERSION file"
		}
	case "node":
		parts := map[string]string{}
		for _, m := range nodeMacro.FindAllStringSubmatch(read(filepath.Join(root, "include", "node", "node_version.h")), -1) {
			parts[m[1]] = m[2]
		}
		if len(parts) == 3 {
			return parts["MAJOR"] + "." + parts["MINOR"] + "." + parts["PATCH"], "node_version.h"
		}
	case "python":
		for _, header := range env.Glob(filepath.ToSlash(root) + "/include/python*/patchlevel.h") {
			// The header must belong to this interpreter, not to another one beside it.
			series := strings.TrimPrefix(filepath.Base(filepath.Dir(header)), "python")
			if base := filepath.Base(real); base != "python"+series && base != "python" && base != "python3" {
				continue
			}
			if m := pythonMacro.FindStringSubmatch(read(header)); m != nil && strings.HasPrefix(m[1], series+".") {
				return m[1], "patchlevel.h"
			}
		}
	case "java":
		if m := javaRelease.FindStringSubmatch(read(filepath.Join(root, "release"))); m != nil {
			return m[1], "JDK release file"
		}
	case "npm", "pnpm", "yarn":
		// The program is a script inside its own package.
		for dir, i := bin, 0; i < 2; dir, i = filepath.Dir(dir), i+1 {
			var manifest struct{ Name, Version string }
			if json.Unmarshal([]byte(read(filepath.Join(dir, "package.json"))), &manifest) == nil && upstreamVersion.MatchString(manifest.Version) &&
				(manifest.Name == tool || tool == "yarn" && manifest.Name == "@yarnpkg/cli-dist") {
				return manifest.Version, "package.json"
			}
		}
	case "rustc", "cargo":
		// Cargo is released with the compiler and numbered like it.
		if m := rustRelease.FindStringSubmatch(read(filepath.Join(root, "lib", "rustlib", "multirust-channel-manifest.toml"))); m != nil {
			return m[1], "Rust toolchain manifest"
		}
	}
	if m := installDir.FindStringSubmatch(filepath.ToSlash(real)); m != nil && m[1] == tool {
		return m[2], "version-named install directory"
	}
	return "", ""
}

// dotnetRuntimes lists the runtimes a .NET installation holds, one directory each.
func dotnetRuntimes(env system.Env, base inventory.Component, real string) []inventory.Component {
	var out []inventory.Component
	for _, shared := range []struct{ dir, name string }{{"Microsoft.AspNetCore.App", "aspnetcore-runtime"}, {"Microsoft.NETCore.App", "dotnet-runtime"}} {
		entries, err := env.ReadDir(filepath.Join(filepath.Dir(real), "shared", shared.dir))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() && upstreamVersion.MatchString(e.Name()) {
				c := base
				c.Name, c.Version, c.Evidence = shared.name, e.Name(), "shared framework directory"
				out = append(out, c)
			}
		}
	}
	return out
}
