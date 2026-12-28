//go:build smoke

package host_test

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lafke/lafke/internal/host"
	"github.com/lafke/lafke/internal/host/advisory"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/system"
)

type call struct {
	name string
	args []string
	took time.Duration
	err  error
	out  []byte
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
		calls = append(calls, call{name, args, time.Since(start), err, out})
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
		t.Logf("exec %8s %7d bytes timeout=%t err=%v %s", c.took.Round(time.Millisecond), len(c.out),
			errors.Is(c.err, context.DeadlineExceeded) || c.took >= 20*time.Second, c.err, program)
	}
	// A scan that could not read what it set out to read must not pass for one that did.
	status := map[string]string{}
	for _, c := range report.Scan.Checks {
		status[c.Name] = string(c.Status)
		if c.Status == inventory.StatusFailed && !strings.HasPrefix(c.Name, "data:") {
			t.Errorf("%s failed: %s", c.Name, c.Detail)
		}
	}
	required := []string{"os"}
	if runtime.GOOS == "windows" {
		required = append(required, "installed-software", "config:firewall", "config:remote-access", "config:listening-services")
		if inv.OS.Build == "" || inv.OS.Name == "" {
			t.Errorf("the Windows version was not read: %q %q", inv.OS.Name, inv.OS.Build)
		}
		for _, ecosystem := range []string{"windows-update", "windows-app"} {
			if !slices.ContainsFunc(inv.Components, func(c inventory.Component) bool { return c.Ecosystem == ecosystem }) {
				t.Errorf("no %s was listed", ecosystem)
			}
		}
		if why, ok := status["windows-updates"]; ok {
			t.Errorf("the update list: %s", why)
		}
	}
	for _, name := range required {
		if status[name] != string(inventory.StatusComplete) {
			t.Errorf("%s is %q, want complete", name, status[name])
		}
	}
	// The settings script reports only switches, so what it said can be logged.
	if status["config:settings"] != "" {
		for _, c := range calls {
			if strings.HasPrefix(filepath.Base(c.name), "powershell") && len(c.out) < 4096 {
				t.Logf("the settings script said %q", c.out)
			}
		}
	}
	// A version probe may time out on a busy machine and is then reported; the commands
	// that read the system may not.
	for _, c := range calls {
		if base := filepath.Base(c.name); (strings.HasPrefix(base, "powershell") || strings.HasPrefix(base, "netstat")) && c.err != nil {
			t.Errorf("%s after %s: %v", base, c.took.Round(time.Millisecond), c.err)
		}
	}
}
