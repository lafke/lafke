package collector_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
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
