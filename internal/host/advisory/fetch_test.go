package advisory_test

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lafke/lafke/internal/host/advisory"
	"github.com/lafke/lafke/internal/host/inventory"
)

var now = time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)

// feeds answers each URL with a fixed body; anything else is a 404.
type feeds struct {
	bodies map[string]string
	asked  []string
	sent   []string
}

func (f *feeds) RoundTrip(req *http.Request) (*http.Response, error) {
	f.asked = append(f.asked, req.URL.String())
	if req.Body != nil {
		raw, _ := io.ReadAll(req.Body)
		f.sent = append(f.sent, string(raw))
	}
	body, ok := f.bodies[req.URL.String()]
	status := http.StatusOK
	if !ok {
		status = http.StatusNotFound
	}
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
}

func fetcher(f *feeds) *advisory.Fetcher {
	out := advisory.NewFetcher()
	out.HTTP = &http.Client{Transport: f}
	out.Now = func() time.Time { return now }
	out.RetryDelay = 0
	return out
}

func zipOf(t *testing.T, files map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func gz(s string) string {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write([]byte(s))
	w.Close()
	return buf.String()
}

func fetch(t *testing.T, id string, bodies map[string]string) advisory.Dataset {
	t.Helper()
	d, err := fetcher(&feeds{bodies: bodies}).Fetch(context.Background(), id, map[string]bool{"CVE-2026-0001": true})
	if err != nil {
		t.Fatalf("%s: %v", id, err)
	}
	return d
}

func record(d advisory.Dataset, pkg, id string) []advisory.Record {
	return slices.DeleteFunc(slices.Clone(d.Records), func(r advisory.Record) bool { return r.Package != pkg || r.ID != id })
}

func one(t *testing.T, d advisory.Dataset, pkg, id string) advisory.Record {
	t.Helper()
	got := record(d, pkg, id)
	if len(got) != 1 {
		t.Fatalf("%s %s: %d records in %+v", pkg, id, len(got), d.Records)
	}
	return got[0]
}

func TestDebian(t *testing.T) {
	d := fetch(t, "debian:trixie", map[string]string{"https://security-tracker.debian.org/tracker/data/json": `{
	 "openssl": {
	  "CVE-1": {"releases": {"trixie": {"status":"resolved","fixed_version":"3.5.1-1","urgency":"high"}, "bookworm": {"status":"open","urgency":"low"}}},
	  "CVE-2": {"releases": {"trixie": {"status":"open","urgency":"unimportant"}}},
	  "CVE-3": {"releases": {"trixie": {"status":"resolved","fixed_version":"0","urgency":"not yet assigned"}}},
	  "CVE-4": {"releases": {"trixie": {"status":"undetermined","urgency":"not yet assigned"}}},
	  "CVE-5": {"releases": {"sid": {"status":"open","urgency":"low"}}}
	 }}`})
	if r := one(t, d, "openssl", "CVE-1"); r.Fixed != "3.5.1-1" || r.Severity != "high" || r.Status != advisory.Fixed {
		t.Fatalf("fixed: %+v", r)
	}
	if r := one(t, d, "openssl", "CVE-2"); r.Severity != "negligible" || r.Status != advisory.Open {
		t.Fatalf("unimportant: %+v", r)
	}
	if one(t, d, "openssl", "CVE-4").Status != advisory.Unknown {
		t.Fatal("undetermined is unknown")
	}
	if len(d.Records) != 3 {
		t.Fatalf("never affected and other releases are left out: %+v", d.Records)
	}
}

func TestUbuntuPrefersTheReleaseEntryAndKeepsProFixes(t *testing.T) {
	url := "https://osv-vulnerabilities.storage.googleapis.com/Ubuntu:24.04:LTS/all.zip"
	d := fetch(t, "ubuntu:24.04", map[string]string{url: zipOf(t, map[string]string{
		"UBUNTU-CVE-2024-6387.json": `{"id":"UBUNTU-CVE-2024-6387","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"affected":[
		 {"package":{"name":"openssh","ecosystem":"Ubuntu:24.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:9.6p1-3ubuntu13.3"}]}],"ecosystem_specific":{"ubuntu_priority":"high"}},
		 {"package":{"name":"openssh","ecosystem":"Ubuntu:22.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:8.9p1-3ubuntu0.10"}]}]},
		 {"package":{"name":"universe","ecosystem":"Ubuntu:24.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]},
		 {"package":{"name":"universe","ecosystem":"Ubuntu:Pro:24.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0-1ubuntu1+esm1"}]}]},
		 {"package":{"name":"openssh","ecosystem":"Ubuntu:Pro:FIPS:24.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"9"}]}]}
		]}`,
		"USN-1-1.json": `{"id":"USN-1-1"}`,
	})})
	if r := one(t, d, "openssh", "CVE-2024-6387"); r.Fixed != "1:9.6p1-3ubuntu13.3" || r.Severity != "high" || r.CVSS != 8.1 {
		t.Fatalf("%+v", r)
	}
	if r := one(t, d, "universe", "CVE-2024-6387"); r.Status != advisory.Fixed || !strings.Contains(r.Note, "Ubuntu Pro") {
		t.Fatalf("pro: %+v", r)
	}
}

func TestAlpineArchAndErrata(t *testing.T) {
	alpine := fetch(t, "alpine:v3.20", map[string]string{
		"https://secdb.alpinelinux.org/v3.20/main.json":      `{"packages":[{"pkg":{"name":"openssl","secfixes":{"3.3.2-r1":["CVE-1 GHSA-x"],"0":["CVE-2"]}}}]}`,
		"https://secdb.alpinelinux.org/v3.20/community.json": `{"packages":[]}`,
	})
	if r := one(t, alpine, "openssl", "CVE-1"); r.Fixed != "3.3.2-r1" || !slices.Equal(r.Aliases, []string{"GHSA-x"}) || len(alpine.Records) != 1 {
		t.Fatalf("%+v", alpine.Records)
	}
	arch := fetch(t, "arch", map[string]string{"https://security.archlinux.org/issues/all.json": `[
	 {"name":"AVG-1","packages":["curl"],"status":"Fixed","severity":"High","fixed":"8.1-1","issues":["CVE-1"]},
	 {"name":"AVG-2","packages":["curl"],"status":"Vulnerable","severity":"Low","fixed":null,"issues":["CVE-2"]},
	 {"name":"AVG-3","packages":["curl"],"status":"Not affected","fixed":null,"issues":["CVE-3"]}]`})
	if one(t, arch, "curl", "CVE-1").Fixed != "8.1-1" || one(t, arch, "curl", "CVE-2").Status != advisory.Open || len(arch.Records) != 2 {
		t.Fatalf("%+v", arch.Records)
	}
	alma := fetch(t, "almalinux:9", map[string]string{"https://osv-vulnerabilities.storage.googleapis.com/AlmaLinux/all.zip": zipOf(t, map[string]string{
		"a.json": `{"id":"ALSA-1","related":["CVE-1","CVE-2"],"summary":"Important: x","affected":[
		 {"package":{"name":"x","ecosystem":"AlmaLinux:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1-2.el9"}]}]},
		 {"package":{"name":"x","ecosystem":"AlmaLinux:8"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1-2.el8"}]}]}]}`,
	})})
	if r := one(t, alma, "x", "CVE-2"); r.Fixed != "1-2.el9" || r.Severity != "high" || len(alma.Records) != 2 {
		t.Fatalf("%+v", alma.Records)
	}
}

func TestNodeRanges(t *testing.T) {
	d := fetch(t, "nodejs", map[string]string{"https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json": `{
	 "1":{"cve":["CVE-1"],"vulnerable":"22.x || 24.x","patched":"^22.23.4","severity":"high"},
	 "2":{"cve":["CVE-2"],"vulnerable":">=6.0.0 <6.1.0 || <= 4","patched":">= 6.0.5"},
	 "3":{"cve":["CVE-3"],"vulnerable":"latest","patched":"^1.0.0"}}`})
	got := record(d, "node", "CVE-1")
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	if got[0].Introduced != "22.0.0" || got[0].Fixed != "22.23.4" {
		t.Fatalf("patched line: %+v", got[0])
	}
	if got[1].Introduced != "24.0.0" || got[1].Status != advisory.Open || got[1].LastAffected != "24.999999.999999" {
		t.Fatalf("unpatched line must stay open and bounded: %+v", got[1])
	}
	two := record(d, "node", "CVE-2")
	if len(two) != 2 || two[0].LastAffected != "4.999999.999999" || two[1].Fixed != "6.0.5" {
		t.Fatalf("%+v", two)
	}
	if !strings.HasPrefix(d.Window, "1 Node.js") {
		t.Fatalf("unreadable ranges must be reported: %q", d.Window)
	}
}

func TestGoAndToolPackages(t *testing.T) {
	d := fetch(t, "go", map[string]string{"https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip": zipOf(t, map[string]string{
		"GO-2026-1.json": `{"id":"GO-2026-1","aliases":["CVE-2026-1"],"affected":[
		 {"package":{"name":"stdlib","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.26.12"},{"introduced":"1.27.0-0"},{"fixed":"1.27.5"}]}]},
		 {"package":{"name":"golang.org/x/net","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.64.0"}]}]}]}`,
	})})
	got := record(d, "stdlib", "CVE-2026-1")
	if len(got) != 2 || len(d.Records) != 2 || got[1].Introduced != "1.27.0-0" || got[1].Fixed != "1.27.5" || !slices.Contains(got[0].Aliases, "GO-2026-1") {
		t.Fatalf("%+v", d.Records)
	}
	f := &feeds{bodies: map[string]string{"https://api.osv.dev/v1/query": `{"vulns":[{"id":"GHSA-1","aliases":["CVE-9"],"database_specific":{"severity":"HIGH"},"affected":[
	 {"package":{"name":"pnpm","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"6.0.0"},{"last_affected":"10.0.0"}]}]}]}]}`}}
	tools, err := fetcher(f).Fetch(context.Background(), "npm-tools", nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := one(t, tools, "pnpm", "CVE-9"); r.Severity != "high" || r.Introduced != "6.0.0" || r.LastAffected != "10.0.0" {
		t.Fatalf("%+v", r)
	}
	for _, body := range f.sent {
		if strings.Contains(body, "version") {
			t.Fatalf("a query must not say which version is installed: %s", body)
		}
	}
}

func TestDotnetMSRCAndApple(t *testing.T) {
	dotnet := fetch(t, "dotnet", map[string]string{
		"https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json": `{"releases-index":[{"channel-version":"8.0","eol-date":"2026-11-10","releases.json":"https://builds.dotnet.microsoft.com/8.json"},{"channel-version":"3.1","releases.json":"x"}]}`,
		"https://builds.dotnet.microsoft.com/8.json":                                      `{"releases":[{"security":true,"cve-list":[{"cve-id":"CVE-1"}],"runtime":{"version":"8.0.34"}},{"security":false,"runtime":{"version":"8.0.35"}}]}`,
	})
	if r := one(t, dotnet, "dotnet-runtime", "CVE-1"); r.Fixed != "8.0.34" || dotnet.Cycles["dotnet"][0].EOL != "2026-11-10" {
		t.Fatalf("%+v", r)
	}
	msrc := fetch(t, "msrc", map[string]string{
		"https://api.msrc.microsoft.com/cvrf/v3.0/updates": `{"value":[{"ID":"2026-Nov","InitialReleaseDate":"2026-11-10T08:00:00Z","CvrfUrl":"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov"},{"ID":"2020-Jan","InitialReleaseDate":"2020-01-01T00:00:00Z","CvrfUrl":"https://api.msrc.microsoft.com/old"}]}`,
		"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov": `{"ProductTree":{"FullProductName":[{"ProductID":"1","Value":"Windows 11 Version 24H2 for x64-based Systems"},{"ProductID":"2","Value":"Raw Image Extension on Windows 11 version 24H2"}]},
		 "Vulnerability":[{"CVE":"CVE-1","Threats":[{"Type":3,"Description":{"Value":"Important"},"ProductID":["1"]}],"CVSSScoreSets":[{"BaseScore":7.8,"ProductID":["1"]}],
		  "Remediations":[{"Type":2,"Description":{"Value":"5131"},"FixedBuild":"10.0.26100.7000","ProductID":["1","2"]},{"Type":3,"ProductID":["1"]}]}]}`,
	})
	if r := one(t, msrc, "windows 11 version 24h2 for x64-based systems", "CVE-1"); r.Fixed != "10.0.26100.7000" || r.Severity != "high" || r.CVSS != 7.8 || r.Note != "KB5131" || len(msrc.Records) != 1 {
		t.Fatalf("%+v", msrc.Records)
	}
	row := func(name, date string) string {
		return `<tr><td class="c"><p>` + name + `</p></td><td><p>Macs</p></td><td><p>` + date + `</p></td></tr>`
	}
	apple := fetch(t, "apple", map[string]string{
		"https://support.apple.com/en-us/100100": "<table>" + row(`<a href="https://support.apple.com/en-us/1">macOS Tahoe 26.7.1</a>`, "21 Dec 2026") +
			row("macOS Sequoia 15.7.5", "1 Dec 2026") + row("iOS 27.3", "21 Dec 2026") + row(`<a href="/en-us/2">macOS Ventura 13.1</a>`, "1 Jan 2020") + "</table>",
		"https://support.apple.com/en-us/1": "<p>CVE-2026-11111</p><p>CVE-2026-11111</p>",
	})
	if r := one(t, apple, "macos", "CVE-2026-11111"); r.Introduced != "26.0" || r.Fixed != "26.7.1" || len(apple.Releases) != 2 {
		t.Fatalf("%+v %+v", apple.Records, apple.Releases)
	}
}

func TestEnrichmentFeeds(t *testing.T) {
	kev := fetch(t, "kev", map[string]string{"https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json": `{"vulnerabilities":[{"cveID":"CVE-1"}]}`})
	epss := fetch(t, "epss", map[string]string{"https://epss.empiricalsecurity.com/epss_scores-current.csv.gz": gz("#model\ncve,epss,percentile\nCVE-1,0.5,0.9\nCVE-2,7,1\n")})
	nvd := fetch(t, "nvd", map[string]string{"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz": gz(`{"format":"x","vulnerabilities":[
	 {"cve":{"id":"CVE-2026-0001","metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":5}},{"type":"Primary","cvssData":{"baseScore":9.8}}]}}},
	 {"cve":{"id":"CVE-2026-0002","metrics":{}}}]}`)})
	if len(kev.KEV) != 1 || epss.EPSS["CVE-1"] != 0.5 || len(epss.EPSS) != 1 || nvd.Scores["CVE-2026-0001"].CVSS != 9.8 || len(nvd.Scores) != 1 {
		t.Fatalf("%+v %+v %+v", kev.KEV, epss.EPSS, nvd.Scores)
	}
	bodies := map[string]string{}
	for _, p := range advisory.Products {
		bodies["https://endoflife.date/api/"+p+".json"] = `[{"cycle":"1","eol":"2020-01-01"},{"cycle":"2","eol":false},{"cycle":"0","eol":true}]`
	}
	got := fetch(t, "eol", bodies).Cycles["debian"]
	if got[0].EOL != "2020-01-01" || got[1].EOL != "" || got[2].EOL != "1970-01-01" {
		t.Fatalf("%+v", got)
	}
}

func TestEmptyOrBrokenSourcesAreErrors(t *testing.T) {
	for _, body := range []string{`{}`, `not json`, ``} {
		if _, err := fetcher(&feeds{bodies: map[string]string{"https://security-tracker.debian.org/tracker/data/json": body}}).Fetch(context.Background(), "debian:trixie", nil); err == nil {
			t.Fatalf("%q must fail", body)
		}
	}
	for _, id := range []string{"debian:../x", "ubuntu:24.04?x", "nope"} {
		if _, err := fetcher(&feeds{}).Fetch(context.Background(), id, nil); err == nil {
			t.Fatalf("%s must be rejected", id)
		}
	}
}

func TestUpdateKeepsTheOldCopyAndStoreDetectsDamage(t *testing.T) {
	store := advisory.Store{Dir: filepath.Join(t.TempDir(), "db")}
	const url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	ok := &feeds{bodies: map[string]string{url: `{"vulnerabilities":[{"cveID":"CVE-1"}]}`}}
	if r := advisory.Update(context.Background(), fetcher(ok), store, []string{"kev"}, nil); r[0].Err != nil || r[0].Entries != 1 {
		t.Fatalf("%+v", r)
	}
	down := &feeds{}
	if r := advisory.Update(context.Background(), fetcher(down), store, []string{"kev"}, nil); r[0].Err == nil {
		t.Fatal("a network failure must be reported")
	}
	if d, err := store.Load("kev"); err != nil || len(d.KEV) != 1 {
		t.Fatalf("the old copy must survive: %v %v", d.KEV, err)
	}
	if _, err := store.Load("epss"); !errors.Is(err, advisory.ErrMissing) {
		t.Fatalf("missing: %v", err)
	}
	file := filepath.Join(store.Dir, "kev.json.gz")
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, damaged := range [][]byte{raw[:len(raw)/2], []byte("junk"), []byte(gz(`{"schema":99}`))} {
		if err := os.WriteFile(file, damaged, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Load("kev"); !errors.Is(err, advisory.ErrCorrupt) {
			t.Fatalf("damaged: %v", err)
		}
	}
	if n, err := store.Remove(); err != nil || n != 1 {
		t.Fatalf("remove: %d %v", n, err)
	}
}

func TestPlanAndList(t *testing.T) {
	ids := advisory.Plan(inventory.OS{Family: "linux", ID: "debian", Codename: "trixie"})
	if ids[0] != "debian:trixie" || ids[len(ids)-1] != "nvd" {
		t.Fatalf("%v", ids)
	}
	if got := advisory.DistroDataset(inventory.OS{Family: "linux", ID: "fedora", Version: "41"}); got != "" {
		t.Fatalf("fedora is not supported: %q", got)
	}
	if got := advisory.DistroDataset(inventory.OS{Family: "linux", ID: "alpine", Version: "3.20.3"}); got != "alpine:v3.20" {
		t.Fatalf("alpine: %q", got)
	}
	store := advisory.Store{Dir: t.TempDir()}
	for _, id := range []string{"debian:trixie", "npm-tools"} {
		if err := store.Save(advisory.Dataset{ID: id, FetchedAt: now, KEV: []string{"x"}}); err != nil {
			t.Fatal(err)
		}
	}
	if got := store.List(); !slices.Equal(got, []string{"debian:trixie", "npm-tools"}) {
		t.Fatalf("list: %v", got)
	}
}

func TestAppleKeepsAReleaseWhosePageFails(t *testing.T) {
	d := fetch(t, "apple", map[string]string{"https://support.apple.com/en-us/100100": `<table><tr><td><a href="https://support.apple.com/en-us/404">macOS Tahoe 26.7</a></td><td>Macs</td><td>1 Dec 2026</td></tr></table>`})
	if len(d.Releases) != 1 || len(d.Gaps) != 1 {
		t.Fatalf("the gap must be recorded: %+v %v", d.Releases, d.Gaps)
	}
}

func TestMicrosoftIsAskedForJSON(t *testing.T) {
	var accept string
	f := advisory.NewFetcher()
	f.RetryDelay = 0
	f.HTTP = &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		accept = req.Header.Get("Accept")
		return nil, errors.New("offline")
	})}
	_, err := f.Fetch(context.Background(), "msrc", nil)
	if err == nil || accept != "application/json" {
		t.Fatalf("accept %q, %v", accept, err)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// Debian drops releases it no longer supports from the tracker.
func TestDebianReleaseMissingFromTheTracker(t *testing.T) {
	body := `{"openssl":{"CVE-1":{"releases":{"trixie":{"status":"open"}}}}}`
	_, err := fetcher(&feeds{bodies: map[string]string{"https://security-tracker.debian.org/tracker/data/json": body}}).Fetch(context.Background(), "debian:bullseye", nil)
	if err == nil || !strings.Contains(err.Error(), "no longer supports") {
		t.Fatalf("err = %v", err)
	}
}
