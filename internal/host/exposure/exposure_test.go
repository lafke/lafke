package exposure_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/exposure"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/system"
)

// fakeProc builds a /proc with a web server that maps libssl and listens on every
// interface, and a process in another mount namespace running the same path.
func fakeProc(t *testing.T) system.Env {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses symbolic links")
	}
	root := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(name, target string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
	}
	link("proc/self/ns/mnt", "mnt:[1]")
	const header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	for pid, ns := range map[string]string{"100": "1", "200": "2"} {
		dir := "proc/" + pid
		link(dir+"/exe", "/usr/sbin/nginx")
		link(dir+"/ns/mnt", "mnt:["+ns+"]")
		link(dir+"/ns/net", "net:["+ns+"]")
		write(dir+"/comm", "nginx\n")
	}
	write("proc/100/cgroup", "0::/system.slice/nginx.service\n")
	write("proc/200/cgroup", "0::/system.slice/docker-"+strings.Repeat("ab", 32)+".scope\n")
	write("proc/100/maps", "7f0000000000-7f0000001000 r-xp 00000000 08:01 1 /usr/lib/libssl.so.3 (deleted)\n"+
		"7f0000002000-7f0000003000 r--p 00000000 08:01 2 /usr/lib/data-only.so\n")
	link("proc/100/fd/6", "socket:[5000]")
	write("proc/100/net/tcp", header+
		"   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5000 1\n"+
		"   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 6000 1\n")
	write("proc/100/net/tcp6", header+
		"   0: 00000000000000000000000001000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 7000 1\n")
	return system.Env{GOOS: "linux", GOARCH: "amd64", Root: root}
}

func TestExposure(t *testing.T) {
	env := fakeProc(t)
	var checks inventory.Inventory
	state := exposure.Collect(context.Background(), env, &checks)

	var listening []string
	for _, l := range state.Summary().Listeners {
		listening = append(listening, l.Address+" "+l.Scope+" "+l.Process)
	}
	slices.Sort(listening)
	want := []string{"0.0.0.0 all-interfaces nginx", "127.0.0.1 loopback ", "::1 loopback "}
	if !slices.Equal(listening, want) {
		t.Errorf("listeners %q, want %q", listening, want)
	}

	inv := inventory.Inventory{Components: []inventory.Component{
		{Name: "libssl3", Source: "openssl", Version: "1", SourceVersion: "1"},
		{Name: "curl", Source: "curl", Version: "1", SourceVersion: "1"},
		{Name: "unlisted", Source: "unlisted", Version: "1", SourceVersion: "1"},
	}}
	findings := []finding.Finding{
		{Advisory: &finding.Advisory{Component: "openssl", Installed: "1"}},
		{Advisory: &finding.Advisory{Component: "curl", Installed: "1"}},
		{Advisory: &finding.Advisory{Component: "unlisted", Installed: "1"}},
	}
	state.Annotate(findings, inv, map[string]string{"/usr/lib/libssl.so.3": "libssl3", "/usr/bin/curl": "curl"}, env)

	used := findings[0].Exposure
	if used.State != finding.RuntimeRunning || !used.RestartPending || !slices.Equal(used.Services, []string{"nginx"}) ||
		len(used.Listeners) != 1 || used.Listeners[0].Via != "library" || len(used.Containers) != 0 {
		t.Errorf("libssl: %+v", used)
	}
	if got := findings[1].Exposure.State; got != finding.RuntimeNotObserved {
		t.Errorf("curl: %s", got)
	}
	if got := findings[2].Exposure.State; got != finding.RuntimeUnknown {
		t.Errorf("a component without a file list: %s", got)
	}
}

func TestExposureElsewhereIsNotClaimed(t *testing.T) {
	var checks inventory.Inventory
	exposure.Collect(context.Background(), system.Env{GOOS: "darwin"}, &checks)
	if len(checks.Checks) != 1 || checks.Checks[0].Status != inventory.StatusUnchecked {
		t.Errorf("%+v", checks.Checks)
	}
}
