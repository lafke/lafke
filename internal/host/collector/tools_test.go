package collector_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/lafke/lafke/internal/host/collector"
	"github.com/lafke/lafke/internal/host/inventory"
)

func TestToolsVersionsOriginsAndCopies(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses Unix permissions and symlinks")
	}
	env := rootfs(t, "linux", map[string]string{
		"usr/bin/python3.13":                         "",
		"usr/bin/git":                                "",
		"usr/bin/unowned":                            "",
		"usr/local/go/bin/go":                        "",
		"usr/local/go/VERSION":                       "go1.27rc1\ntime x\n",
		"home/u/.nvm/versions/node/v22.1.0/bin/node": "",
		"home/u/.nvm/versions/node/v24.1.0/bin/node": "",
		"home/u/.local/bin/dotnet":                   "",
		"home/u/.local/bin/ruby":                     "",
		"open/node":                                  "",
		"var/lib/dpkg/info/python3.13-minimal.list":  "/usr/bin/python3.13\n",
		"var/lib/dpkg/info/git.list":                 "/bin/git\n",
	})
	for _, p := range []string{"usr/bin/python3.13", "usr/bin/git", "usr/local/go/bin/go", "home/u/.nvm/versions/node/v22.1.0/bin/node",
		"home/u/.nvm/versions/node/v24.1.0/bin/node", "home/u/.local/bin/dotnet", "home/u/.local/bin/ruby", "open/node"} {
		if err := os.Chmod(filepath.Join(env.Root, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("python3.13", filepath.Join(env.Root, "usr/bin/python3")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(env.Root, "open"), 0o777); err != nil {
		t.Fatal(err)
	}
	env.Home, env.Path = "/home/u", []string{"/usr/bin", "/home/u/.local/bin", "/home/u/.nvm/versions/node/v22.1.0/bin", "/open"}
	env.Exec = func(_ context.Context, name string, args ...string) ([]byte, error) {
		name = filepath.ToSlash(name)
		switch {
		case strings.HasPrefix(name, "/open"):
			t.Errorf("ran a program from a world-writable directory: %s", name)
		case strings.HasSuffix(name, "python3") || strings.HasSuffix(name, "python3.13"):
			return []byte("Python 3.13.5\n"), nil
		case strings.HasSuffix(name, "git"):
			return []byte("git version 2.47.3\n"), nil
		case strings.Contains(name, "v22.1.0"):
			return []byte("v22.1.0\n"), nil
		case strings.Contains(name, "v24.1.0"):
			return []byte("v24.1.0\n"), nil
		case strings.HasSuffix(name, "dotnet"):
			return []byte("Microsoft.AspNetCore.App 8.0.1 [/x]\nMicrosoft.NETCore.App 8.0.1 [/x]\nMicrosoft.NETCore.App 9.0.0 [/x]\n"), nil
		}
		return nil, errors.New("broken")
	}
	var inv inventory.Inventory
	collector.Tools(context.Background(), env, &inv)
	inv.Normalize()

	want := map[string]string{
		"python 3.13.5":            "system:python3.13-minimal",
		"git 2.47.3":               "system:git",
		"go 1.27.0-rc.1":           "manual",
		"node 22.1.0":              "version-manager:nvm",
		"node 24.1.0":              "version-manager:nvm",
		"dotnet-runtime 8.0.1":     "manual",
		"dotnet-runtime 9.0.0":     "manual",
		"aspnetcore-runtime 8.0.1": "manual",
	}
	for _, c := range inv.Components {
		key := c.Name + " " + c.Version
		if want[key] != c.Origin {
			t.Errorf("%s: origin %q, want %q", key, c.Origin, want[key])
		}
		delete(want, key)
		for _, p := range c.Paths {
			if strings.HasPrefix(p, "/home/") {
				t.Errorf("home directory shown: %s", p)
			}
		}
	}
	if len(want) > 0 {
		t.Errorf("not found: %v", want)
	}
	var notes []string
	for _, c := range inv.Checks {
		notes = append(notes, c.Status+" "+c.Detail)
	}
	got := strings.Join(notes, "\n")
	if !strings.Contains(got, "did not report a version: ~/.local/bin/ruby") || !strings.Contains(got, "world-writable") {
		t.Errorf("checks:\n%s", got)
	}
}

func TestMacOSDoesNotRunAppleStubs(t *testing.T) {
	env := rootfs(t, "darwin", map[string]string{"usr/bin/git": ""})
	env.Path = []string{"/usr/bin"}
	env.Exec = func(context.Context, string, ...string) ([]byte, error) {
		t.Error("an Apple stub was run")
		return nil, errors.New("no")
	}
	var inv inventory.Inventory
	collector.Tools(context.Background(), env, &inv)
}

func TestVersionsAreReadWithoutRunningAnything(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses Unix permissions")
	}
	programs := []string{"usr/bin/git", "opt/node/bin/node", "opt/node/lib/node_modules/npm/bin/npm", "opt/jdk/bin/java",
		"opt/py/bin/python3.14", "opt/dotnet/dotnet",
		"opt/rust/bin/rustc", "opt/rust/bin/cargo", "srv/mise/installs/bun/1.4.5/bin/bun"}
	files := map[string]string{
		"var/lib/dpkg/info/git.list":                           "/usr/bin/git\n",
		"opt/node/include/node/node_version.h":                 "#define NODE_MAJOR_VERSION 24\n#define NODE_MINOR_VERSION 2\n#define NODE_PATCH_VERSION 1\n",
		"opt/node/lib/node_modules/npm/package.json":           `{"name":"npm","version":"11.3.0"}`,
		"opt/jdk/release":                                      "JAVA_VERSION=\"21.0.8\"\n",
		"opt/py/include/python3.14/patchlevel.h":               "#define PY_VERSION      \"3.14.4\"\n",
		"opt/dotnet/shared/Microsoft.NETCore.App/9.0.1/x":      "",
		"opt/rust/lib/rustlib/multirust-channel-manifest.toml": "[pkg.rustc]\nversion = \"1.101.0 (abc 2026-12-01)\"\n",
	}
	for _, p := range programs {
		files[p] = ""
	}
	env := rootfs(t, "linux", files)
	for _, p := range programs {
		if err := os.Chmod(filepath.Join(env.Root, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env.Path = []string{"/usr/bin", "/opt/node/bin", "/opt/node/lib/node_modules/npm/bin", "/opt/jdk/bin", "/opt/py/bin", "/opt/dotnet", "/opt/rust/bin", "/srv/mise/installs/bun/1.4.5/bin"}
	env.Exec = func(_ context.Context, name string, _ ...string) ([]byte, error) {
		t.Errorf("ran %s", name)
		return nil, errors.New("not run")
	}
	inv := inventory.Inventory{Components: []inventory.Component{{Kind: inventory.KindPackage, Ecosystem: "deb", Name: "git", Version: "1:2.47.3-0+deb13u1"}}}
	collector.Tools(context.Background(), env, &inv)
	var got []string
	for _, c := range inv.Components {
		if c.Kind == inventory.KindTool {
			got = append(got, c.Name+" "+c.Version)
		}
	}
	slices.Sort(got)
	want := []string{"bun 1.4.5", "cargo 1.101.0", "dotnet-runtime 9.0.1", "git 2.47.3", "java 21.0.8", "node 24.2.1", "npm 11.3.0", "python 3.14.4", "rustc 1.101.0"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
