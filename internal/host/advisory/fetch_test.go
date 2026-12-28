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
	// built is the Last-Modified header of each answer, when set.
	built string
	asked []string
	sent  []string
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
	header := http.Header{}
	if f.built != "" {
		header.Set("Last-Modified", f.built)
	}
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Body: io.NopCloser(strings.NewReader(body)), Header: header, Request: req}, nil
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

const debianZip = "https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip"

func debianCVE(cve, release, events, urgency string) string {
	return `{"id":"DEBIAN-` + cve + `","upstream":["` + cve + `"],"affected":[{"package":{"name":"openssl","ecosystem":"Debian:` + release +
		`"},"ranges":[{"type":"ECOSYSTEM","events":[` + events + `]}],"ecosystem_specific":{"urgency":"` + urgency + `"}}]}`
}

func TestDebian(t *testing.T) {
	const open, fixed = `{"introduced":"0"}`, `{"introduced":"0"},{"fixed":"3.5.1-1"}`
	web := &feeds{bodies: map[string]string{debianZip: zipOf(t, map[string]string{
		"DEBIAN-CVE-1.json": debianCVE("CVE-1", "13", fixed, "high"),
		"DEBIAN-CVE-2.json": debianCVE("CVE-2", "13", open, "unimportant"),
		"DEBIAN-CVE-3.json": debianCVE("CVE-3", "13", open, "not yet assigned"),
		"DEBIAN-CVE-4.json": debianCVE("CVE-4", "12", open, "low"),
		"DSA-1-1.json":      `{"id":"DSA-1-1"}`,
	})}}
	d, err := fetcher(web).Fetch(context.Background(), "debian:trixie", nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := one(t, d, "openssl", "CVE-1"); r.Fixed != "3.5.1-1" || r.Severity != "high" || r.Status != advisory.Fixed {
		t.Fatalf("fixed: %+v", r)
	}
	if r := one(t, d, "openssl", "CVE-2"); r.Severity != "negligible" || r.Status != advisory.Open {
		t.Fatalf("unimportant: %+v", r)
	}
	if r := one(t, d, "openssl", "CVE-3"); r.Status != advisory.Open || r.Severity != "" {
		t.Fatalf("unrated: %+v", r)
	}
	if len(d.Records) != 3 || d.Window == "" {
		t.Fatalf("other releases are left out: %+v", d.Records)
	}
	if !slices.Equal(web.asked, []string{debianZip}) {
		t.Fatalf("only the licensed source is asked: %v", web.asked)
	}
}

func TestHeldSourcesAreNotFetched(t *testing.T) {
	for _, id := range []string{"arch", "msrc", "nope"} {
		web := &feeds{}
		if _, err := fetcher(web).Fetch(context.Background(), id, nil); !errors.Is(err, advisory.ErrHeld) || len(web.asked) != 0 {
			t.Fatalf("%s: %v %v", id, err, web.asked)
		}
	}
}

// Every source a plan or the library feeds name has reviewed terms or is held with a reason.
func TestEverySourceHasAPolicy(t *testing.T) {
	ids := []string{"cve", "msrc", "nodejs", "go", "npm-tools", "dotnet", "eol", "kev", "epss", "nvd"}
	for _, o := range []string{"debian", "ubuntu", "alpine", "almalinux", "rocky", "rhel", "opensuse-leap", "arch"} {
		ids = append(ids, advisory.DistroDataset(inventory.OS{Family: "linux", ID: o, Codename: "trixie", Version: "9.1"}))
	}
	for ecosystem := range advisory.Libraries {
		ids = append(ids, advisory.LibraryDataset(ecosystem))
	}
	for _, id := range ids {
		p := advisory.Policy(id)
		switch p.Use {
		case advisory.Held:
			if p.Reason == "" || p.Reason == advisory.Policy("nope").Reason {
				t.Errorf("%s: held without its own reason", id)
			}
		case advisory.Allowed, advisory.Conditional:
			if p.License == "" || !strings.HasPrefix(p.Terms, "https://") {
				t.Errorf("%s: %+v", id, p)
			}
		default:
			t.Errorf("%s: use %q", id, p.Use)
		}
	}
}

func TestUbuntuPrefersTheReleaseEntryAndKeepsProFixes(t *testing.T) {
	url := "https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip"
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

// An export its publisher stopped rebuilding looks complete and is not.
func TestAbandonedExportIsReported(t *testing.T) {
	url := "https://osv-vulnerabilities.storage.googleapis.com/AlmaLinux/all.zip"
	body := zipOf(t, map[string]string{"a.json": `{"id":"ALSA-1","related":["CVE-1"],"affected":[{"package":{"name":"x","ecosystem":"AlmaLinux:10"},"ranges":[{"type":"ECOSYSTEM","events":[{"fixed":"1"}]}]}]}`})
	for built, stale := range map[time.Time]bool{now.Add(-24 * time.Hour): false, now.AddDate(-2, 0, 0): true} {
		d, err := fetcher(&feeds{bodies: map[string]string{url: body}, built: built.UTC().Format(http.TimeFormat)}).
			Fetch(context.Background(), "almalinux:10", nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.ContainsFunc(d.Gaps, func(g string) bool { return strings.Contains(g, "was last built") }); got != stale {
			t.Errorf("built %s: gaps %q", built, d.Gaps)
		}
	}
}

func TestAlpineAndErrata(t *testing.T) {
	alpine := fetch(t, "alpine:v3.20", map[string]string{
		"https://secdb.alpinelinux.org/v3.20/main.json":      `{"packages":[{"pkg":{"name":"openssl","secfixes":{"3.3.2-r1":["CVE-1 GHSA-x"],"0":["CVE-2"]}}}]}`,
		"https://secdb.alpinelinux.org/v3.20/community.json": `{"packages":[]}`,
	})
	if r := one(t, alpine, "openssl", "CVE-1"); r.Fixed != "3.3.2-r1" || !slices.Equal(r.Aliases, []string{"GHSA-x"}) || len(alpine.Records) != 1 {
		t.Fatalf("%+v", alpine.Records)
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

// The Go database leaves the module range open when the fix is not a module version.
func TestGoCustomRanges(t *testing.T) {
	entry := func(id, custom string) string {
		return `{"id":"` + id + `","affected":[{"package":{"name":"stdlib","ecosystem":"Go"},
		 "ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"}]}],
		 "ecosystem_specific":{"custom_ranges":[{"type":"ECOSYSTEM","events":[` + custom + `]}]}}]}`
	}
	d := fetch(t, "go", map[string]string{"https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip": zipOf(t, map[string]string{
		"GO-2026-1.json": entry("GO-2026-1", `{"introduced":"0"},{"fixed":"2.2.0"}`),
		"GO-2026-2.json": entry("GO-2026-2", `{"introduced":"0"},{"fixed":"2026.01.final"}`),
		"GO-2026-3.json": entry("GO-2026-3", `{"introduced":"0"}`),
	})})
	if r := one(t, d, "stdlib", "GO-2026-1"); r.Introduced != "1.0.0" || r.Fixed != "2.2.0" || r.Status != advisory.Fixed {
		t.Fatalf("%+v", r)
	}
	// A version that cannot be ordered, or no end at all, leaves the range open.
	for _, id := range []string{"GO-2026-2", "GO-2026-3"} {
		if r := one(t, d, "stdlib", id); r.Introduced != "1.0.0" || r.Fixed != "" || r.Status != advisory.Open {
			t.Fatalf("%+v", r)
		}
	}
}

func TestDotnetAndMSRC(t *testing.T) {
	defer advisory.Allow("msrc")()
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
}

func TestCVEListRecords(t *testing.T) {
	record := func(assigner, state, id, affected string) string {
		return `{"cveMetadata":{"cveId":"` + id + `","assignerShortName":"` + assigner + `","state":"` + state + `","datePublished":"2026-07-01T00:00:00Z"},
		"containers":{"cna":{"affected":` + affected + `,"metrics":[{"other":{"content":{"text":"Low"}}}]}}}`
	}
	inner := zipOf(t, map[string]string{
		"cves/2026/1xxx/CVE-2026-1.json": record("apple", "PUBLISHED", "CVE-2026-1", `[{"vendor":"Apple","product":"macOS","versions":[{"version":"0","status":"affected","lessThan":"26.7"},{"version":"0","status":"affected","lessThan":"15.7.1 (a)"}]},{"vendor":"Apple","product":"Safari","versions":[{"version":"0","status":"affected","lessThan":"26.7"}]}]`),
		"cves/2026/1xxx/CVE-2026-2.json": record("openssl", "PUBLISHED", "CVE-2026-2", `[{"vendor":"OpenSSL","product":"OpenSSL","defaultStatus":"unaffected","versions":[{"version":"3.5.0","status":"affected","lessThan":"3.5.5"},{"version":"3.5.5","status":"unaffected"}]}]`),
		"cves/2026/1xxx/CVE-2026-3.json": record("GitHub_M", "PUBLISHED", "CVE-2026-3", `[{"vendor":"git","product":"git","versions":[{"status":"affected","version":">= 2.47.0, < 2.47.2"},{"status":"affected","version":"<= 2.40.3"},{"status":"affected","version":"= 2.48.0"},{"status":"affected","version":"some builds"}]}]`),
		"cves/2026/1xxx/CVE-2026-4.json": record("apple", "REJECTED", "CVE-2026-4", `[{"vendor":"Apple","product":"macOS","versions":[{"version":"0","status":"affected","lessThan":"26.7"}]}]`),
		// Another authority's account of the same product is not Apple's.
		"cves/2026/1xxx/CVE-2026-5.json": record("mitre", "PUBLISHED", "CVE-2026-5", `[{"vendor":"Apple","product":"macOS","versions":[{"version":"0","status":"affected","lessThan":"26.7"}]}]`),
		"cves/delta.json":                `{"changes":["apple"]}`,
		// The spellings older records use.
		"cves/2018/1xxx/CVE-2018-1.json": record("openssl", "PUBLISHED", "CVE-2018-1", `[{"vendor":"OpenSSL","product":"OpenSSL","versions":[{"status":"affected","version":"Fixed in OpenSSL 1.0.2u (Affected 1.0.2-1.0.2t)"}]}]`),
		"cves/2019/1xxx/CVE-2019-1.json": record("php", "PUBLISHED", "CVE-2019-1", `[{"vendor":"PHP Group","product":"PHP","versions":[{"status":"affected","version":"7.3.x","lessThan":"7.3.29"},{"status":"affected","version":"7.2.x below 7.2.21"}]}]`),
	})
	asset := "https://github.com/CVEProject/cvelistV5/releases/download/cve_x/2026-12-27_all_CVEs_at_midnight.zip.zip"
	d := fetch(t, "cve", map[string]string{
		"https://api.github.com/repos/CVEProject/cvelistV5/releases/latest": `{"tag_name":"cve_x","assets":[{"name":"2026-12-27_all_CVEs_at_midnight.zip.zip","browser_download_url":"` + asset + `"}]}`,
		asset: zipOf(t, map[string]string{"cves.zip": inner}),
	})
	var got []string
	for _, r := range d.Records {
		got = append(got, strings.Join([]string{r.Package, r.ID, r.Introduced, r.Fixed, r.LastAffected}, "|"))
	}
	slices.Sort(got)
	want := []string{
		"git|CVE-2026-3|2.47.0|2.47.2|", "git|CVE-2026-3|2.48.0||2.48.0", "git|CVE-2026-3|||2.40.3",
		"macos|CVE-2026-1||15.7.1|", "macos|CVE-2026-1||26.7|", "openssl|CVE-2026-2|3.5.0|3.5.5|",
		"openssl|CVE-2018-1|1.0.2|1.0.2u|", "php|CVE-2019-1|7.2.0|7.2.21|", "php|CVE-2019-1|7.3.0|7.3.29|",
	}
	slices.Sort(want)
	if !slices.Equal(got, want) || len(d.Releases) != 2 || !strings.Contains(d.Window, "1 version entries") {
		t.Fatalf("%v %v %q", got, d.Releases, d.Window)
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
		if _, err := fetcher(&feeds{bodies: map[string]string{debianZip: body}}).Fetch(context.Background(), "debian:trixie", nil); err == nil {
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
	g, ok2 := store.Current("kev")
	if !ok2 {
		t.Fatal("no manifest")
	}
	file := filepath.Join(store.Dir, g.File)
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

func TestMicrosoftIsAskedForJSON(t *testing.T) {
	defer advisory.Allow("msrc")()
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

func TestDebianReleaseWithoutData(t *testing.T) {
	other := zipOf(t, map[string]string{"DEBIAN-CVE-1.json": debianCVE("CVE-1", "13", `{"introduced":"0"}`, "low")})
	for _, id := range []string{"debian:jessie", "debian:bookworm"} {
		if _, err := fetcher(&feeds{bodies: map[string]string{debianZip: other}}).Fetch(context.Background(), id, nil); err == nil {
			t.Fatalf("%s: an empty dataset would read as a clean system", id)
		}
	}
}

func TestRedHatAndOpenSUSEErrata(t *testing.T) {
	record := func(id, ecosystem, fixed string) string {
		return `{"id":"` + id + `","upstream":["CVE-2026-1"],"affected":[{"package":{"name":"gzip","ecosystem":"` + ecosystem + `"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"` + fixed + `"}]}]}]}`
	}
	rhel := fetch(t, "rhel:9", map[string]string{"https://osv-vulnerabilities.storage.googleapis.com/Red%20Hat/all.zip": zipOf(t, map[string]string{
		"a.json": record("RHSA-2026:1", "Red Hat:enterprise_linux:9::baseos", "0:1.10-9.el9"),
		"b.json": record("RHSA-2026:1", "Red Hat:enterprise_linux:9::appstream", "0:1.10-9.el9"),
		// Another major release and an extended support stream.
		"c.json": record("RHSA-2026:2", "Red Hat:enterprise_linux:90::baseos", "0:2-1"),
		"d.json": record("RHSA-2026:3", "Red Hat:rhel_eus:9.4::baseos", "0:3-1"),
	})})
	if r := one(t, rhel, "gzip", "CVE-2026-1"); len(rhel.Records) != 1 || r.Fixed != "0:1.10-9.el9" || rhel.Window == "" {
		t.Fatalf("%+v", rhel.Records)
	}
	suse := fetch(t, "opensuse:15.6", map[string]string{"https://osv-vulnerabilities.storage.googleapis.com/openSUSE/all.zip": zipOf(t, map[string]string{
		"a.json": record("openSUSE-SU-2026:1", "openSUSE:Leap 15.6", "1.10-150600.1.1"),
		"b.json": record("openSUSE-SU-2026:2", "openSUSE:Tumbleweed", "1.14-1.1"),
	})})
	if len(suse.Records) != 1 || suse.Records[0].Fixed != "1.10-150600.1.1" {
		t.Fatalf("%+v", suse.Records)
	}
}

func TestRetiredDebianReleaseKeepsItsPublishedFixes(t *testing.T) {
	d := fetch(t, "debian:bullseye", map[string]string{
		"https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip": zipOf(t, map[string]string{
			"DLA-1-1.json": `{"id":"DLA-1-1","upstream":["CVE-2026-1","DEBIAN-CVE-2026-1"],"affected":[{"package":{"name":"openssl","ecosystem":"Debian:11"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.1.1w-0+deb11u9"}]}]}]}`,
			"old.json":     `{"id":"DEBIAN-CVE-2","withdrawn":"2026-01-01T00:00:00Z","affected":[{"package":{"name":"openssl","ecosystem":"Debian:11"},"ranges":[{"type":"ECOSYSTEM","events":[{"fixed":"1"}]}]}]}`,
		}),
	})
	if r := one(t, d, "openssl", "CVE-2026-1"); r.Fixed != "1.1.1w-0+deb11u9" || len(d.Records) != 1 || len(d.Gaps) != 1 {
		t.Fatalf("%+v %v", d.Records, d.Gaps)
	}
}

func TestMSRCReusesUnchangedMonths(t *testing.T) {
	defer advisory.Allow("msrc")()
	const base = "https://api.msrc.microsoft.com/cvrf/v3.0/"
	index := func(revised string) string {
		return `{"value":[{"ID":"2026-Oct","InitialReleaseDate":"2026-10-13T08:00:00Z","CurrentReleaseDate":"2026-10-13T08:00:00Z","CvrfUrl":"` + base + `cvrf/2026-Oct"},
		{"ID":"2026-Nov","InitialReleaseDate":"2026-11-10T08:00:00Z","CurrentReleaseDate":"` + revised + `","CvrfUrl":"` + base + `cvrf/2026-Nov"}]}`
	}
	month := func(cve string) string {
		return `{"ProductTree":{"FullProductName":[{"ProductID":"1","Value":"Windows 11 Version 24H2 for x64-based Systems"}]},"Vulnerability":[{"CVE":"` + cve + `","Remediations":[{"Type":2,"FixedBuild":"10.0.26100.1","ProductID":["1"]}]}]}`
	}
	web := &feeds{bodies: map[string]string{base + "updates": index("2026-11-10T08:00:00Z"), base + "cvrf/2026-Oct": month("CVE-1"), base + "cvrf/2026-Nov": month("CVE-2")}}
	store := advisory.Store{Dir: t.TempDir()}
	f := fetcher(web)
	advisory.Update(context.Background(), f, store, []string{"msrc"}, nil)

	// November is revised and replaces CVE-2; October is not asked for again.
	web.asked = nil
	web.bodies[base+"updates"], web.bodies[base+"cvrf/2026-Nov"] = index("2026-11-20T08:00:00Z"), month("CVE-3")
	advisory.Update(context.Background(), f, store, []string{"msrc"}, nil)
	d, err := store.Load("msrc")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, r := range d.Records {
		ids = append(ids, r.ID)
	}
	slices.Sort(ids)
	if !slices.Equal(ids, []string{"CVE-1", "CVE-3"}) || slices.Contains(web.asked, base+"cvrf/2026-Oct") {
		t.Fatalf("%v %v", ids, web.asked)
	}
}

func TestLibraryFeed(t *testing.T) {
	d := fetch(t, "osv:pypi", map[string]string{"https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip": zipOf(t, map[string]string{
		"GHSA-a.json": `{"id":"GHSA-a","aliases":["CVE-2026-1"],"affected":[{"package":{"name":"Py_YAML","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.4"}]}]}]}`,
		"MAL-1.json":  `{"id":"MAL-1","affected":[{"package":{"name":"evil","ecosystem":"PyPI"},"versions":["1.0","1.1"]}]}`,
		"gone.json":   `{"id":"GHSA-b","withdrawn":"2026-01-01T00:00:00Z","affected":[{"package":{"name":"x","ecosystem":"PyPI"},"versions":["1"]}]}`,
	})})
	r := one(t, d, "py-yaml", "CVE-2026-1")
	if r.Fixed != "5.4" || len(d.Records) != 3 || d.ID != "osv:pypi" {
		t.Fatalf("%+v", d.Records)
	}
}

func TestStoreReadsOnlyTheWantedPackages(t *testing.T) {
	store := advisory.Store{Dir: t.TempDir()}
	d := advisory.Dataset{ID: "debian:trixie", FetchedAt: now, Window: "w", Gaps: []string{"g"}, Records: []advisory.Record{
		{Package: "openssl", ID: "CVE-1"}, {Package: "curl", ID: "CVE-2"}}}
	if err := store.Save(d); err != nil {
		t.Fatal(err)
	}
	got, err := store.LoadPackages(d.ID, func(p string) bool { return p == "curl" })
	if err != nil || len(got.Records) != 1 || got.Records[0].ID != "CVE-2" || got.Window != "w" || len(got.Gaps) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	// Records that are all filtered out do not make the dataset look empty or damaged.
	if got, err = store.LoadPackages(d.ID, func(string) bool { return false }); err != nil || len(got.Records) != 0 {
		t.Fatalf("%+v %v", got, err)
	}
	for _, damaged := range []string{`{"schema":1,"id":"debian:trixie","records":[{"p":"a"}`, `{"schema":1,"records":3}`, `[]`, `{"schema":1} {}`} {
		// Without a manifest the file a previous version wrote is read.
		os.Remove(filepath.Join(store.Dir, "debian-trixie.manifest.json"))
		if err := os.WriteFile(filepath.Join(store.Dir, "debian-trixie.json.gz"), []byte(gz(damaged)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Load(d.ID); !errors.Is(err, advisory.ErrCorrupt) {
			t.Errorf("%s: %v", damaged, err)
		}
	}
}
