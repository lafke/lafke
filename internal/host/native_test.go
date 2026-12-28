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
		probe(t, run)
	}
}

// probe times single statements with the environment lafke passes on and with the
// whole one, and names the variables whose absence makes PowerShell slow.
func probe(t *testing.T, run func(context.Context, string, ...string) ([]byte, error)) {
	raw, err := run(context.Background(), "cmd.exe", "/c", "set")
	if err != nil {
		t.Fatal(err)
	}
	var passed []string
	has := map[string]bool{}
	for line := range strings.Lines(string(raw)) {
		if line = strings.TrimRight(line, "\r\n"); strings.Contains(line, "=") {
			passed = append(passed, line)
			k, _, _ := strings.Cut(line, "=")
			has[strings.ToUpper(k)] = true
		}
	}
	took := func(environ []string, script string) time.Duration {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
		cmd.Env = environ
		start := time.Now()
		_ = cmd.Run()
		return time.Since(start).Round(time.Millisecond)
	}
	for _, script := range []string{
		"exit",
		"$v=Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'",
		"@{a=1} | ConvertTo-Json",
		"Get-HotFix | Out-Null",
		"Get-NetFirewallProfile -PolicyStore ActiveStore | Out-Null",
		"Get-BitLockerVolume -MountPoint $env:SystemDrive | Out-Null",
	} {
		t.Logf("probe passed %8s whole %8s  %s", took(passed, script), took(os.Environ(), script), script)
	}
	var missing []string
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); k != "" && !has[strings.ToUpper(k)] {
			missing = append(missing, kv)
		}
	}
	const script = "@{a=1} | ConvertTo-Json"
	slow := took(passed, script)
	all := took(append(slices.Clone(passed), missing...), script)
	t.Logf("passed %s, passed and missing %s (%d missing)", slow, all, len(missing))
	if slow < 5*time.Second || all > slow/2 {
		return
	}
	for len(missing) > 1 {
		half := missing[:len(missing)/2]
		if took(append(slices.Clone(passed), half...), script) < slow/2 {
			missing = half
		} else {
			missing = missing[len(half):]
		}
	}
	name, _, _ := strings.Cut(missing[0], "=")
	t.Logf("the variable that matters: %s (with it alone: %s)", name, took(append(slices.Clone(passed), missing[0]), script))
}
