package cli_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lafke/lafke/internal/cli"
	"github.com/lafke/lafke/internal/engine/enginetest"
	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/advisory"
	"github.com/lafke/lafke/internal/host/drift"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/system"
	"github.com/lafke/lafke/schemas"
)

type noNetwork struct{ t *testing.T }

func (n noNetwork) RoundTrip(r *http.Request) (*http.Response, error) {
	n.t.Errorf("network request: %s", r.URL)
	return nil, errors.New("blocked")
}

var advisoryOS = inventory.OS{Family: "linux", ID: "debian", Version: "13", Codename: "trixie", Arch: "amd64"}

// fakeHost points lafke host at a Debian root and an empty cache, with no network.
func fakeHost(t *testing.T) advisory.Store {
	t.Helper()
	isolateHome(t)
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("LocalAppData", cache)
	root := t.TempDir()
	for name, body := range map[string]string{
		"etc/os-release":            "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n",
		"proc/sys/kernel/osrelease": "6.12.57+deb13-amd64\n",
		"var/lib/dpkg/status":       "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.5.1-1\n",
	} {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(cli.SetHostEnv(system.Env{GOOS: "linux", GOARCH: "amd64", Root: root}))
	transport := http.DefaultTransport
	http.DefaultTransport = noNetwork{t}
	t.Cleanup(func() { http.DefaultTransport = transport })
	dir, err := advisory.DefaultDir()
	if err != nil {
		t.Fatal(err)
	}
	return advisory.Store{Dir: dir}
}

func saveAdvisories(t *testing.T, store advisory.Store) {
	t.Helper()
	now := time.Now().UTC()
	for _, id := range advisory.Plan(advisoryOS) {
		d := advisory.Dataset{ID: id, URL: "https://example.test/" + id, FetchedAt: now}
		switch id {
		case "kev":
			d.KEV = []string{"CVE-2025-0001"}
		case "epss":
			d.EPSS = map[string]float64{"CVE-2026-0001": 0.2}
		case "nvd":
			d.Scores = map[string]advisory.Score{"CVE-2026-0001": {CVSS: 7.5}}
		case "eol":
			d.Cycles = map[string][]advisory.Cycle{"debian": {{Cycle: "13", EOL: "2030-06-30"}}}
		default:
			d.Records = []advisory.Record{{Package: "example", ID: "CVE-2025-0002", Status: advisory.Fixed, Fixed: "1.0.0"}}
		}
		if id == "debian:trixie" {
			d.Records = []advisory.Record{{Package: "openssl", ID: "CVE-2026-0001", Status: advisory.Fixed, Fixed: "3.5.1-2", Severity: "high"}}
		}
		if err := store.Save(d); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHostReportsVulnerability(t *testing.T) {
	saveAdvisories(t, fakeHost(t))

	out, err := runCLIErr(t, "host", "--offline", "--vulnerabilities", "--format", "json")
	if err == nil || !strings.Contains(err.Error(), "findings at or above high: 1") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	raw := runCLI(t, "host", "--offline", "--vulnerabilities", "--format", "json", "--no-fail")
	if err := schemas.Validate("host-report.schema.json", raw); err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	var report finding.Report
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if report.Scan == nil || report.Scan.Status == "failed" || len(report.Scan.Data) == 0 {
		t.Fatalf("scan = %+v", report.Scan)
	}

	ranked := runCLI(t, "host", "--prioritize", "--format", "json", "--no-fail")
	if err := schemas.Validate("priority-report.schema.json", ranked); err != nil {
		t.Fatalf("%v\n%s", err, ranked)
	}
	for format, want := range map[string]string{
		"text": "host scan ", "markdown": "Host scan ", "sarif": `"executionSuccessful": true`,
		"junit": "known-vulnerability:CVE-2026-0001",
	} {
		if got := string(runCLI(t, "host", "--format", format, "--no-fail")); !strings.Contains(got, want) {
			t.Errorf("%s output lacks %q:\n%s", format, want, got)
		}
	}
}

// Without data, a scan must fail loudly instead of reading as clean.
func TestHostWithoutDatabaseIsIncomplete(t *testing.T) {
	store := fakeHost(t)
	for _, damaged := range []bool{false, true} {
		if damaged {
			saveAdvisories(t, store)
			paths, err := filepath.Glob(filepath.Join(store.Dir, "*.data.gz"))
			if err != nil || len(paths) == 0 {
				t.Fatal("no datasets", err)
			}
			for _, p := range paths {
				if err := os.WriteFile(p, []byte("not gzip"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, format := range []string{"json", "sarif"} {
			out, err := runCLIErr(t, "host", "--vulnerabilities", "--no-fail", "--format", format)
			if err == nil || !strings.Contains(err.Error(), "host scan incomplete") {
				t.Fatalf("damaged=%v err = %v", damaged, err)
			}
			if !strings.Contains(out, "host:scan-incomplete") {
				t.Fatalf("damaged=%v output:\n%s", damaged, out)
			}
		}
	}
}

func TestHostDB(t *testing.T) {
	store := fakeHost(t)
	if _, err := runCLIErr(t, "host", "db", "update", "--offline"); err == nil || !strings.Contains(err.Error(), "offline") {
		t.Fatalf("err = %v", err)
	}
	saveAdvisories(t, store)
	if got := string(runCLI(t, "host", "db", "status")); !strings.Contains(got, "debian:trixie") || !strings.Contains(got, "1 entries") {
		t.Fatalf("status:\n%s", got)
	}
	runCLI(t, "host", "db", "clear")
	if got := store.List(); len(got) != 0 {
		t.Fatalf("after clear: %v", got)
	}
}

func TestSecurityScansHostOnlyWhenAsked(t *testing.T) {
	enginetest.Require(t)
	saveAdvisories(t, fakeHost(t))
	dir := t.TempDir()
	plain := runCLI(t, "security", dir, "--offline", "--no-fail", "--format", "json")
	if strings.Contains(string(plain), `"scan"`) || strings.Contains(string(plain), "host:") {
		t.Fatalf("security scanned the host without --host:\n%s", plain)
	}
	with := runCLI(t, "security", dir, "--host", "--offline", "--no-fail", "--format", "json")
	if err := schemas.Validate("security-report.schema.json", with); err != nil {
		t.Fatalf("%v\n%s", err, with)
	}
	for _, want := range []string{`"scan"`, "known-vulnerability:CVE-2026-0001"} {
		if !strings.Contains(string(with), want) {
			t.Fatalf("lacks %s:\n%s", want, with)
		}
	}
}

// macOS is judged by the CVE list, and nothing is ever asked of Apple's website.
func TestHostDBUpdateNeverAsksApple(t *testing.T) {
	fakeHost(t)
	t.Cleanup(cli.SetHostEnv(system.Env{GOOS: "darwin", GOARCH: "arm64", Root: t.TempDir()}))
	var asked []string
	t.Cleanup(cli.SetHostTransport(roundTrip(func(r *http.Request) (*http.Response, error) {
		asked = append(asked, r.URL.Host)
		return nil, errors.New("blocked")
	})))
	out, err := runCLIErr(t, "host", "db", "update")
	if err == nil || !strings.Contains(out, "cve") || !slices.Contains(asked, "api.github.com") {
		t.Fatalf("err = %v %v\n%s", err, asked, out)
	}
	for _, host := range asked {
		if strings.HasSuffix(host, "apple.com") {
			t.Fatalf("asked %s", host)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHostRuntime(t *testing.T) {
	store := fakeHost(t)
	saveAdvisories(t, store)
	raw := runCLI(t, "host", "--runtime", "--vulnerabilities", "--format", "json", "--no-fail")
	if err := schemas.Validate("host-report.schema.json", raw); err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	var report finding.Report
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if report.Scan.Runtime == nil {
		t.Fatal("no runtime summary")
	}
	// Nothing was readable on the fake host, so no component may be called unused.
	for _, f := range report.Findings {
		if f.Exposure != nil && f.Exposure.State != finding.RuntimeUnknown {
			t.Errorf("%s: %+v", f.ID, f.Exposure)
		}
	}
}

// A snapshot, an upgrade and a comparison, all offline.
func TestHostSnapshotAndDiff(t *testing.T) {
	store := fakeHost(t)
	saveAdvisories(t, store)
	before := filepath.Join(t.TempDir(), "before.json")
	out, _ := status(t, "host", "snapshot")
	if err := os.WriteFile(before, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, code := status(t, "host", "--new-only", "--no-fail"); code == 0 {
		t.Error("--new-only without --since accepted")
	}
	unchanged, _ := status(t, "host", "--new-only", "--since", before, "--format", "json")
	if strings.Contains(unchanged, "CVE-2026-0001") {
		t.Errorf("old finding reported as new: %s", unchanged)
	}

	for spec, want := range map[string]string{"cyclonedx": "pkg:deb/debian/openssl@3.5.1-1", "spdx": "SPDXRef"} {
		out, _ := status(t, "host", "--format", spec)
		if !strings.Contains(out, want) {
			t.Errorf("%s lacks %s", spec, want)
		}
	}

	root := cli.HostRoot()
	upgraded := "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.5.1-2\n"
	if err := os.WriteFile(filepath.Join(root, "var/lib/dpkg/status"), []byte(upgraded), 0o644); err != nil {
		t.Fatal(err)
	}
	out, _ = status(t, "host", "diff", before, "--format", "json")
	var d drift.Diff
	if err := schemas.Validate("host-diff.schema.json", []byte(out)); err != nil {
		t.Error(err)
	}
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatal(err, string(out))
	}
	i := slices.IndexFunc(d.Gone, func(g drift.Gone) bool { return g.Finding.ID == "known-vulnerability:CVE-2026-0001" })
	if i < 0 || d.Gone[i].State != drift.Fixed {
		t.Errorf("upgrade not reported as fixed: %s", out)
	}

	// Without the advisory data the same absence proves nothing.
	if _, err := store.Remove(); err != nil {
		t.Fatal(err)
	}
	out, _ = status(t, "host", "diff", before)
	if !strings.Contains(out, "unverified known-vulnerability:CVE-2026-0001") {
		t.Errorf("missing data reported as a change:\n%s", out)
	}
}

func TestHostAppliesVEXWithoutRemovingFindings(t *testing.T) {
	saveAdvisories(t, fakeHost(t))
	path := filepath.Join(t.TempDir(), "vendor.openvex.json")
	doc := `{"@context":"https://openvex.dev/ns/v0.2.0","author":"Vendor","timestamp":"2026-01-01T00:00:00Z","statements":[
{"vulnerability":{"name":"CVE-2026-0001"},"products":[{"@id":"pkg:deb/debian/openssl@3.5.1-1"}],"status":"not_affected","justification":"vulnerable_code_not_present"}]}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, code := status(t, "host", "--vex", path); code == 0 {
		t.Error("--vex accepted without a trust setting")
	}
	out, _ := status(t, "host", "--vex", path, "--vex-unsigned-author", "Vendor", "--format", "json")
	if err := schemas.Validate("host-report.schema.json", []byte(out)); err != nil {
		t.Error(err)
	}
	var report finding.Report
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err, out)
	}
	i := slices.IndexFunc(report.Findings, func(f finding.Finding) bool { return f.ID == "known-vulnerability:CVE-2026-0001" })
	if i < 0 || report.Findings[i].Suppressed == nil || report.Findings[i].VEX == nil {
		t.Fatalf("finding removed or not suppressed: %s", out)
	}
}

func TestRemediatePlansHostReport(t *testing.T) {
	saveAdvisories(t, fakeHost(t))
	path := filepath.Join(t.TempDir(), "report.json")
	out, _ := status(t, "host", "--format", "json")
	if err := os.WriteFile(path, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, code := status(t, "remediate", path, "--format", "json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, plan)
	}
	if err := schemas.Validate("remediation-plan.schema.json", []byte(plan)); err != nil {
		t.Error(err)
	}
	if !strings.Contains(plan, `"target": "3.5.1-2"`) {
		t.Errorf("no target version: %s", plan)
	}
}

func TestHostDBRollback(t *testing.T) {
	store := fakeHost(t)
	save := func(entries int) {
		d := advisory.Dataset{ID: "debian:trixie", FetchedAt: time.Date(2026, 12, entries, 0, 0, 0, 0, time.UTC)}
		for i := range entries {
			d.Records = append(d.Records, advisory.Record{Package: "bash", ID: fmt.Sprintf("CVE-2026-%d", 1000+i), Status: "affected"})
		}
		if err := store.Save(d); err != nil {
			t.Fatal(err)
		}
	}
	save(1)
	if _, err := runCLIErr(t, "host", "db", "rollback", "debian:trixie"); err == nil || !strings.Contains(err.Error(), "no previous copy") {
		t.Fatalf("rollback of a first copy: %v", err)
	}
	save(2)
	if got := string(runCLI(t, "host", "db", "rollback", "debian:trixie")); !strings.Contains(got, "1 entries") {
		t.Fatalf("rollback: %s", got)
	}
	if got := string(runCLI(t, "host", "db", "status")); !strings.Contains(got, "previous copy: 2026-12-02T00:00:00Z, 2 entries") {
		t.Fatalf("status: %s", got)
	}
}

// --output is a global flag, so commands below host honor it too.
func TestOutputReachesNestedCommands(t *testing.T) {
	fakeHost(t)
	out := filepath.Join(t.TempDir(), "snapshot.json")
	if got := string(runCLI(t, "host", "snapshot", "--output", out)); strings.Contains(got, "\"version\"") {
		t.Fatalf("stdout: %s", got)
	}
	runCLI(t, "host", "diff", out, out)
}

// An incomplete host scan fails the unified report as it fails lafke host.
func TestSecurityHostWithoutDatabaseIsIncomplete(t *testing.T) {
	enginetest.Require(t)
	fakeHost(t)
	out, err := runCLIErr(t, "security", t.TempDir(), "--host", "--offline", "--no-fail")
	if err == nil || !strings.Contains(err.Error(), "host scan incomplete") {
		t.Fatalf("err = %v\n%s", err, out)
	}
}
