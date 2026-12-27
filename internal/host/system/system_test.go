package system_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/lafke/lafke/internal/host/system"
)

func TestLocalRunDropsSecretsAndRelativePath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /usr/bin/env")
	}
	t.Setenv("GITHUB_TOKEN", "secret-value")
	t.Setenv("PATH", "relative:/usr/bin:/bin:.")
	env := system.Local()
	for _, p := range env.Path {
		if !filepath.IsAbs(p) {
			t.Fatalf("relative PATH entry kept: %q", p)
		}
	}
	out, err := env.Run(context.Background(), "env")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "secret-value") {
		t.Fatal("environment secrets must not reach probed programs")
	}
	if !strings.Contains(string(out), "GOTOOLCHAIN=local") {
		t.Fatalf("probes must stay local:\n%s", out)
	}
	if _, err := env.Run(context.Background(), "lafke-no-such-program"); !errors.Is(err, system.ErrNotFound) {
		t.Fatalf("missing program: %v", err)
	}
}

func TestRootedPaths(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "a.conf"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	env := system.Env{Root: root, Home: "/home/someone"}
	if raw, err := env.ReadFile("/etc/a.conf"); err != nil || string(raw) != "x" {
		t.Fatalf("%q %v", raw, err)
	}
	if got := env.Glob("/etc/*.conf"); len(got) != 1 || filepath.ToSlash(got[0]) != "/etc/a.conf" {
		t.Fatalf("glob: %v", got)
	}
	if got := env.Display("/home/someone/.ssh"); got != "~/.ssh" {
		t.Fatalf("display: %s", got)
	}
	if got := env.Display("/home/someoneelse"); got != "/home/someoneelse" {
		t.Fatalf("display: %s", got)
	}
}
