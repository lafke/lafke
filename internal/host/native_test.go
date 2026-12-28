//go:build smoke

package host_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lafke/lafke/internal/host"
	"github.com/lafke/lafke/internal/host/advisory"
	"github.com/lafke/lafke/internal/host/system"
)

type call struct {
	name string
	args []string
	took time.Duration
	err  error
	size int
}

// TestNativeHost scans the machine at hand and reports what each program it ran cost.
func TestNativeHost(t *testing.T) {
	env := system.Local()
	run := env.Exec
	var mu sync.Mutex
	var calls []call
	env.Exec = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		start := time.Now()
		out, err := run(ctx, name, args...)
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, call{name, args, time.Since(start), err, len(out)})
		return out, err
	}

	start := time.Now()
	report, inv := host.Inspect(context.Background(), host.Options{
		Runtime: false, Env: env, Store: advisory.Store{Dir: t.TempDir()}, Now: time.Now(),
		Vulnerabilities: true, Misconfigurations: true,
	})
	t.Logf("scan took %s, %d components, os %q %q build %q arch %q", time.Since(start).Round(time.Millisecond),
		len(inv.Components), inv.OS.ID, inv.OS.Name, inv.OS.Build, inv.OS.Arch)
	for _, c := range report.Scan.Checks {
		t.Logf("check %-32s %-10s %s", c.Name, c.Status, c.Detail)
	}
	slices.SortFunc(calls, func(a, b call) int { return int(b.took - a.took) })
	for _, c := range calls {
		program := filepath.Base(c.name)
		if len(c.args) > 0 && len(c.args[len(c.args)-1]) < 40 {
			program += " " + strings.Join(c.args, " ")
		}
		t.Logf("exec %8s %7d bytes timeout=%t err=%v %s", c.took.Round(time.Millisecond), c.size,
			errors.Is(c.err, context.DeadlineExceeded) || c.took >= 20*time.Second, c.err, program)
	}
	if runtime.GOOS == "windows" {
		compare(t, calls)
	}
}

// compare runs each PowerShell script again under other environments, to tell what
// makes it slow.
func compare(t *testing.T, calls []call) {
	system32 := os.Getenv("SystemRoot") + `\System32\WindowsPowerShell\v1.0\Modules`
	variants := []struct {
		name string
		set  map[string]string
	}{
		{"inherited", nil},
		{"system modules only", map[string]string{"PSModulePath": system32}},
		{"empty profile", map[string]string{"LOCALAPPDATA": t.TempDir(), "APPDATA": t.TempDir()}},
		{"empty profile, system modules", map[string]string{"LOCALAPPDATA": t.TempDir(), "APPDATA": t.TempDir(), "PSModulePath": system32}},
	}
	t.Logf("PSModulePath=%s", os.Getenv("PSModulePath"))
	for i, c := range calls {
		if !strings.HasPrefix(filepath.Base(c.name), "powershell") {
			continue
		}
		for _, v := range variants {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			cmd := exec.CommandContext(ctx, c.name, c.args...)
			cmd.Env = os.Environ()
			for k, value := range v.set {
				cmd.Env = append(cmd.Env, k+"="+value)
			}
			start := time.Now()
			out, err := cmd.Output()
			cancel()
			t.Logf("script %d, %-30s %8s %7d bytes err=%v", i, v.name, time.Since(start).Round(time.Millisecond), len(out), err)
		}
	}
}
