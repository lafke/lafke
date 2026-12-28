package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lafke/lafke/internal/host/advisory"
	"github.com/lafke/lafke/schemas"
)

func TestRootfsScan(t *testing.T) {
	store := fakeHost(t)
	t.Setenv("LAFKE_ENGINE", "")
	root := t.TempDir()
	for name, body := range map[string]string{
		"etc/os-release":      "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n",
		"var/lib/dpkg/status": "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.5.1-1\n",
	} {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Save(advisory.Dataset{ID: "debian:trixie", URL: "https://example.test/debian", FetchedAt: time.Now().UTC(),
		Records: []advisory.Record{{Package: "openssl", ID: "CVE-2026-0001", Status: advisory.Fixed, Fixed: "3.5.2-1", Severity: "critical"}}}); err != nil {
		t.Fatal(err)
	}
	out, code := status(t, "rootfs", root, "--arch", "amd64", "--format", "json")
	if code != 1 || !strings.Contains(out, `"known-vulnerability:CVE-2026-0001"`) {
		t.Fatalf("code %d:\n%s", code, out)
	}
	raw := []byte(out[strings.Index(out, "{") : strings.LastIndex(out, "}")+1])
	if err := schemas.Validate("rootfs-report.schema.json", raw); err != nil {
		t.Fatal(err)
	}
}

func TestContainerScannerFlags(t *testing.T) {
	fakeHost(t)
	for _, args := range [][]string{
		{"container", "nginx", "--scanner", "other"},
		{"container", "nginx", "--platform", "linux/arm64"},
		// The registry is never contacted without permission.
		{"container", "nginx", "--scanner", "native"},
		{"container", "nginx", "--scanner", "native", "--offline"},
		{"container", "--archive", "missing.tar", "--scanner", "native"},
	} {
		if out, code := status(t, args...); code != 2 {
			t.Errorf("%v: code %d\n%s", args, code, out)
		}
	}
}
