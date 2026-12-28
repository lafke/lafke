//go:build smoke

// Package smoke runs a built lafke on the machine at hand, the way a user would. It
// needs no engine, database or network:
//
//	go build -o bin/ ./cmd/lafke
//	LAFKE_BIN=$PWD/bin/lafke go test -tags smoke ./scripts/smoke
package smoke

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type result struct {
	exit           int
	stdout, stderr string
}

// lafke runs the built program with an empty home, so nothing of the user's is read or
// written, and with a proxy that counts whoever tries to reach the network.
func lafke(t *testing.T, args ...string) result {
	t.Helper()
	bin := os.Getenv("LAFKE_BIN")
	if bin == "" {
		t.Fatal("LAFKE_BIN names no built lafke")
	}
	if runtime.GOOS == "windows" && !strings.HasSuffix(bin, ".exe") {
		bin += ".exe"
	}
	home := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = home
	cmd.Env = append(os.Environ(), "HOME="+home, "USERPROFILE="+home, "XDG_CACHE_HOME="+home, "XDG_CONFIG_HOME="+home,
		"LocalAppData="+home, "AppData="+home, "HTTPS_PROXY="+proxy, "HTTP_PROXY="+proxy, "NO_PROXY=")
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatalf("%v: %v", args, err)
	}
	r := result{cmd.ProcessState.ExitCode(), out.String(), errOut.String()}
	if ctx.Err() != nil || strings.Contains(r.stderr, "panic:") || r.exit < 0 || r.exit > 2 {
		t.Fatalf("%v: exit %d\n%s", args, r.exit, r.stderr)
	}
	return r
}

var (
	proxy       string
	connections atomic.Int64
)

func TestMain(m *testing.M) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	proxy = "http://" + listener.Addr().String()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
			c.Close()
		}
	}()
	code := m.Run()
	// This sees only what honors the proxy variables; it is not a packet capture.
	if n := connections.Load(); n != 0 && code == 0 {
		os.Stderr.WriteString("an offline command reached for the network\n")
		code = 1
	}
	os.Exit(code)
}

type report struct {
	Tool string `json:"tool"`
	Scan struct {
		Status     string `json:"status"`
		Components int    `json:"components"`
		Checks     []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
			Detail string `json:"detail"`
		} `json:"checks"`
	} `json:"scan"`
}

func decode(t *testing.T, r result, into any) {
	t.Helper()
	if err := json.Unmarshal([]byte(r.stdout), into); err != nil {
		t.Fatalf("not JSON: %v\n%.500s\n%s", err, r.stdout, r.stderr)
	}
}

func TestVersionAndHelp(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"--help"}, {"host", "--help"}} {
		if r := lafke(t, args...); r.exit != 0 || r.stdout == "" {
			t.Errorf("%v: exit %d", args, r.exit)
		}
	}
}

func TestHost(t *testing.T) {
	r := lafke(t, "host", "--offline", "--format", "json")
	var got report
	decode(t, r, &got)
	if got.Tool != "host" || got.Scan.Components == 0 {
		t.Errorf("tool %q found %d components", got.Tool, got.Scan.Components)
	}
	// With no database, vulnerabilities cannot be checked, which is never a pass.
	if r.exit != 2 {
		t.Errorf("exit %d without a database", r.exit)
	}
	// Exit 2 and a component or two would also come from a scan that read nothing of
	// the system, so what it says it read is looked at.
	complete := func(got report, names ...string) {
		t.Helper()
		status := map[string]string{}
		for _, c := range got.Scan.Checks {
			status[c.Name] = c.Status
			if c.Status == "failed" && !strings.HasPrefix(c.Name, "data:") {
				t.Errorf("%s failed: %s", c.Name, c.Detail)
			}
		}
		for _, name := range names {
			if status[name] != "complete" {
				t.Errorf("%s is %q, want complete; checks: %+v", name, status[name], got.Scan.Checks)
			}
		}
	}
	windows := runtime.GOOS == "windows"
	required := []string{"os"}
	if windows {
		required = append(required, "installed-software")
	}
	complete(got, required...)

	var settings report
	decode(t, lafke(t, "host", "--offline", "--misconfigurations", "--format", "json"), &settings)
	required = nil
	if windows {
		required = []string{"config:firewall", "config:listening-services"}
	}
	complete(settings, required...)

	var running report
	decode(t, lafke(t, "host", "--offline", "--runtime", "--format", "json", "--no-fail"), &running)
	complete(running, "os")
}

func TestHostSBOM(t *testing.T) {
	for format, key := range map[string]string{"cyclonedx": "bomFormat", "spdx": "spdxVersion"} {
		var doc map[string]any
		decode(t, lafke(t, "host", "--offline", "--format", format), &doc)
		if doc[key] == nil {
			t.Errorf("%s: no %s", format, key)
		}
	}
}

func TestSnapshotAndDiff(t *testing.T) {
	file := filepath.Join(t.TempDir(), "before ü.json")
	if r := lafke(t, "host", "snapshot", "--offline", "--output", file); r.exit != 0 {
		t.Fatalf("snapshot: exit %d\n%s", r.exit, r.stderr)
	}
	if r := lafke(t, "host", "diff", file, file, "--format", "json"); r.exit != 0 {
		t.Fatalf("diff: exit %d\n%s", r.exit, r.stderr)
	}
}

func TestArtifactInAPathWithSpaces(t *testing.T) {
	raw, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "build output ü")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// This test binary is a Go program of the running platform.
	file := filepath.Join(dir, "program.exe")
	if err := os.WriteFile(file, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	var got report
	decode(t, lafke(t, "artifact", file, "--offline", "--format", "json"), &got)
	if got.Tool != "artifact" || got.Scan.Components == 0 {
		t.Errorf("tool %q found %d components", got.Tool, got.Scan.Components)
	}
}

func TestOfflineAndUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"host", "db", "update", "--offline"},
		{"host", "--bogus"},
		{"artifact", "does-not-exist"},
	} {
		if r := lafke(t, args...); r.exit != 2 || r.stderr == "" {
			t.Errorf("%v: exit %d, stderr %q", args, r.exit, r.stderr)
		}
	}
}
