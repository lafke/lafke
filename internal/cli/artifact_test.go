package cli_test

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lafke/lafke/internal/cli"
	"github.com/lafke/lafke/internal/host/advisory"
	"github.com/lafke/lafke/schemas"
)

func wheel(t *testing.T, name, version string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name+"-"+version+"-py3-none-any.whl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := zip.NewWriter(f)
	entry, err := w.Create(name + "-" + version + ".dist-info/METADATA")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte("Name: " + name + "\nVersion: " + version + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestArtifactScan(t *testing.T) {
	store := fakeHost(t)
	target := wheel(t, "demo", "1.0")

	// Without the ecosystem's advisories the result is incomplete, not clean.
	out, code := status(t, "artifact", target)
	if code != 2 || !strings.Contains(out, "artifact:scan-incomplete") {
		t.Fatalf("code %d without data:\n%s", code, out)
	}

	err := store.Save(advisory.Dataset{ID: "osv:pypi", URL: "https://example.test/pypi", FetchedAt: time.Now().UTC(),
		Records: []advisory.Record{{Package: "demo", ID: "CVE-2026-0001", Status: advisory.Fixed, Fixed: "1.1", Severity: "critical"}}})
	if err != nil {
		t.Fatal(err)
	}
	out, code = status(t, "artifact", target, "--offline", "--format", "json")
	if code != 1 || !strings.Contains(out, `"known-vulnerability:CVE-2026-0001"`) {
		t.Fatalf("code %d:\n%s", code, out)
	}
	raw := []byte(out[strings.Index(out, "{") : strings.LastIndex(out, "}")+1])
	if err := schemas.Validate("artifact-report.schema.json", raw); err != nil {
		t.Fatal(err)
	}

	for format, want := range map[string]string{
		"cyclonedx": `"purl": "pkg:pypi/demo@1.0"`,
		"spdx":      `"referenceLocator": "pkg:pypi/demo@1.0"`,
		"sarif":     `"ruleId": "known-vulnerability"`,
	} {
		if out, _ := status(t, "artifact", target, "--format", format); !strings.Contains(out, want) {
			t.Errorf("%s lacks %s:\n%s", format, want, out)
		}
	}
	if out, code := status(t, "artifact", filepath.Join(t.TempDir(), "missing")); code != 2 {
		t.Errorf("missing path: code %d\n%s", code, out)
	}
}

// status runs the CLI and returns its output and exit status.
func status(t *testing.T, args ...string) (string, int) {
	t.Helper()
	out, err := runCLIErr(t, args...)
	return out, cli.ExitStatus(err)
}
