package matcher_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/advisory"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/matcher"
)

var now = time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)

func loader(err map[string]error, sets ...advisory.Dataset) matcher.Loader {
	return func(id string, _ func(string) bool) (advisory.Dataset, error) {
		if e := err[id]; e != nil {
			return advisory.Dataset{}, e
		}
		for _, d := range sets {
			if d.ID == id {
				return d, nil
			}
		}
		return advisory.Dataset{}, advisory.ErrMissing
	}
}

func set(id string, records ...advisory.Record) advisory.Dataset {
	return advisory.Dataset{ID: id, URL: "https://example.test/" + id, FetchedAt: now.Add(-time.Hour), Records: records}
}

func deb(name, version, source string) inventory.Component {
	return inventory.Component{Kind: inventory.KindPackage, Ecosystem: "deb", Name: name, Version: version, Source: source, SourceVersion: version, Evidence: "dpkg"}
}

var debian = inventory.OS{Family: "linux", ID: "debian", Version: "13", Codename: "trixie", Arch: "amd64"}

func keys(r matcher.Result) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.ID+" "+f.Subject)
	}
	slices.Sort(out)
	return out
}

func get(t *testing.T, r matcher.Result, id string) finding.Finding {
	t.Helper()
	i := slices.IndexFunc(r.Findings, func(f finding.Finding) bool { return f.ID == id })
	if i < 0 {
		t.Fatalf("no %s in %v", id, keys(r))
	}
	return r.Findings[i]
}

func checkStatus(r matcher.Result, name string) []string {
	var out []string
	for _, c := range r.Checks {
		if c.Name == name {
			out = append(out, c.Status+": "+c.Detail)
		}
	}
	return out
}

func TestPackagesDeduplicateAndRate(t *testing.T) {
	inv := inventory.Inventory{OS: debian, Components: []inventory.Component{
		deb("openssl", "3.5.1-1", "openssl"), deb("libssl3t64", "3.5.1-1", "openssl"),
		deb("curl", "8.14.1-2+deb13u2", "curl"),
		{Kind: inventory.KindPackage, Ecosystem: "deb", Name: "docker-ce", Version: "1", Foreign: true},
	}}
	r := matcher.Match(inv, loader(nil,
		set("debian:trixie",
			advisory.Record{Package: "openssl", ID: "CVE-1", Status: advisory.Fixed, Fixed: "3.5.1-2"},
			advisory.Record{Package: "openssl", ID: "CVE-1", Status: advisory.Fixed, Fixed: "3.5.1-2"},
			advisory.Record{Package: "openssl", ID: "CVE-2", Status: advisory.Open, Severity: "negligible"},
			advisory.Record{Package: "openssl", ID: "CVE-3", Status: advisory.Unknown},
			// Fixed by a backport: the version number is older than upstream's fix.
			advisory.Record{Package: "curl", ID: "CVE-4", Status: advisory.Fixed, Fixed: "8.14.1-2+deb13u2"},
			advisory.Record{Package: "docker-ce", ID: "CVE-5", Status: advisory.Open},
		),
		advisory.Dataset{ID: "kev", FetchedAt: now, KEV: []string{"CVE-1"}},
		advisory.Dataset{ID: "epss", FetchedAt: now, EPSS: map[string]float64{"CVE-1": 0.4}},
		advisory.Dataset{ID: "nvd", FetchedAt: now, Scores: map[string]advisory.Score{"CVE-1": {CVSS: 9.8}, "CVE-2": {CVSS: 9.8}}},
	), now)
	want := []string{
		"host:undetermined:CVE-3 host:deb:openssl@3.5.1-1",
		"known-vulnerability:CVE-1 host:deb:openssl@3.5.1-1",
		"known-vulnerability:CVE-2 host:deb:openssl@3.5.1-1",
	}
	if got := keys(r); !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
	one := get(t, r, "known-vulnerability:CVE-1")
	a := one.Advisory
	if one.Severity != finding.SeverityCritical || a.Fixed != "3.5.1-2" || a.Affected != "< 3.5.1-2" || a.KEV == nil || !*a.KEV || *a.EPSS != 0.4 || a.CVSS != 9.8 {
		t.Fatalf("%+v %+v", one, a)
	}
	if !strings.Contains(one.Detail, "exploited in the wild") || !strings.Contains(a.Evidence, "openssl, libssl3t64") {
		t.Fatalf("%s | %s", one.Detail, a.Evidence)
	}
	// The vendor's rating beats the CVSS score.
	if two := get(t, r, "known-vulnerability:CVE-2"); two.Severity != finding.SeverityInfo || two.Advisory.Status != advisory.Open || *two.Advisory.KEV {
		t.Fatalf("%+v %+v", two, two.Advisory)
	}
	if got := checkStatus(r, "vulnerabilities:unmatched"); len(got) != 1 || !strings.Contains(got[0], "docker-ce") {
		t.Fatalf("a foreign package is unchecked, not clean: %v", got)
	}
}

func TestOnlyTheRunningKernelIsEvaluated(t *testing.T) {
	image := func(version string, running bool) inventory.Component {
		c := deb("linux-image-"+version, version, "linux")
		c.Running = running
		return c
	}
	data := loader(nil, set("debian:trixie", advisory.Record{Package: "linux", ID: "CVE-1", Status: advisory.Fixed, Fixed: "6.12.57-1"}))
	inv := inventory.Inventory{OS: debian, Components: []inventory.Component{
		image("6.12.48-1", true), image("6.12.57-1", false), deb("linux-libc-dev", "6.12.48-1", "linux"),
	}}
	r := matcher.Match(inv, data, now)
	// The newer image has the fix, and the headers are not a kernel.
	if got := keys(r); !slices.Equal(got, []string{"known-vulnerability:CVE-1 host:deb:linux@6.12.48-1"}) {
		t.Fatalf("got %v", got)
	}
	if !strings.Contains(r.Findings[0].Remediation, "Reboot") {
		t.Fatalf("remediation: %s", r.Findings[0].Remediation)
	}
	// Booted into the fixed kernel, the old one stays in the report.
	inv.Components = []inventory.Component{image("6.12.48-1", false), image("6.12.57-1", true)}
	r = matcher.Match(inv, data, now)
	if got := keys(r); !slices.Equal(got, []string{"host:kernel-not-running host:deb:linux@6.12.48-1"}) {
		t.Fatalf("got %v", got)
	}
	container := inventory.Inventory{OS: debian, Components: []inventory.Component{deb("linux-libc-dev", "6.12.48-1", "linux")}}
	container.OS.Container = true
	r = matcher.Match(container, data, now)
	if len(r.Findings) != 0 || len(checkStatus(r, "vulnerabilities:kernel")) != 1 {
		t.Fatalf("%v %v", keys(r), r.Checks)
	}
}

func TestToolsVersionsAndAliases(t *testing.T) {
	tool := func(name, version, origin string) inventory.Component {
		return inventory.Component{Kind: inventory.KindTool, Ecosystem: "tool", Name: name, Version: version, Origin: origin, Evidence: "--version"}
	}
	inv := inventory.Inventory{OS: debian, Components: []inventory.Component{
		tool("node", "22.1.0", "manual"), tool("node", "24.22.1", "version-manager:mise"),
		tool("node", "20.0.0", "system:nodejs"), tool("go", "1.27.0-rc.1", "manual"), tool("pnpm", "10.0.0", "manual"),
		tool("python", "3.8.20", "manual"),
	}}
	r := matcher.Match(inv, loader(nil,
		set("nodejs",
			advisory.Record{Package: "node", ID: "CVE-1", Status: advisory.Fixed, Introduced: "22.0.0", Fixed: "22.23.4"},
			advisory.Record{Package: "node", ID: "CVE-1", Status: advisory.Fixed, Introduced: "24.0.0", Fixed: "24.22.1"},
		),
		set("go",
			advisory.Record{Package: "stdlib", ID: "CVE-2", Status: advisory.Fixed, Fixed: "1.26.12"},
			advisory.Record{Package: "stdlib", ID: "CVE-2", Status: advisory.Fixed, Introduced: "1.27.0-0", Fixed: "1.27.5"},
		),
		set("npm-tools",
			advisory.Record{Package: "pnpm", ID: "CVE-3", Aliases: []string{"GHSA-a"}, Status: advisory.Fixed, Fixed: "10.27.0"},
			advisory.Record{Package: "pnpm", ID: "GHSA-a", Status: advisory.Fixed, Fixed: "10.28.0"},
		),
		advisory.Dataset{ID: "eol", FetchedAt: now, Cycles: map[string][]advisory.Cycle{
			"python": {{Cycle: "3.8", EOL: "2024-10-07"}}, "nodejs": {{Cycle: "22", EOL: "2027-04-30"}},
			"debian": {{Cycle: "13", EOL: "2030-06-30"}},
		}},
	), now)
	want := []string{
		"host:end-of-life host:tool:python@3.8.20",
		"known-vulnerability:CVE-1 host:tool:node@22.1.0",
		"known-vulnerability:CVE-2 host:tool:go@1.27.0-rc.1",
		"known-vulnerability:CVE-3 host:tool:pnpm@10.0.0",
	}
	if got := keys(r); !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
	if a := get(t, r, "known-vulnerability:CVE-3").Advisory; !slices.Equal(a.IDs, []string{"CVE-3", "GHSA-a"}) || a.Fixed != "10.27.0" {
		t.Fatalf("%+v", a)
	}
	if got := checkStatus(r, "vulnerabilities:unmatched"); len(got) != 1 || !strings.Contains(got[0], "python 3.8.20") {
		t.Fatalf("%v", got)
	}
}

func TestMissingDamagedAndStaleData(t *testing.T) {
	inv := inventory.Inventory{OS: debian, Components: []inventory.Component{deb("a", "1", "a")}}
	for err, want := range map[error]string{advisory.ErrMissing: "failed: not downloaded", advisory.ErrCorrupt: "failed: damaged"} {
		r := matcher.Match(inv, loader(map[string]error{"debian:trixie": err}), now)
		if got := checkStatus(r, "data:debian:trixie"); len(got) != 1 || !strings.HasPrefix(got[0], want) {
			t.Fatalf("%v: %v", err, got)
		}
	}
	old := set("debian:trixie", advisory.Record{Package: "a", ID: "CVE-1", Status: advisory.Open})
	old.FetchedAt = now.Add(-30 * 24 * time.Hour)
	r := matcher.Match(inv, loader(nil, old), now)
	if get(t, r, "host:database-stale").Subject != "host:data:debian:trixie" {
		t.Fatal(keys(r))
	}
	if got := checkStatus(r, "data:kev"); len(got) != 1 || !strings.HasPrefix(got[0], "unchecked") {
		t.Fatalf("missing enrichment is unchecked: %v", got)
	}
	if get(t, r, "known-vulnerability:CVE-1").Advisory.KEV != nil {
		t.Fatal("without the catalog, KEV status is unknown, not false")
	}
	fedora := inventory.Inventory{OS: inventory.OS{Family: "linux", ID: "fedora"}, Components: inv.Components}
	if got := checkStatus(matcher.Match(fedora, loader(nil), now), "vulnerabilities:system-packages"); len(got) != 1 {
		t.Fatalf("%v", got)
	}
}

func TestWindowsCumulativeUpdates(t *testing.T) {
	defer matcher.Allow("msrc")()
	const product = "windows 11 version 24h2 for x64-based systems"
	os := inventory.OS{Family: "windows", ID: "windows", Version: "24H2", Build: "10.0.26100.6899", Variant: "Client", Arch: "amd64"}
	if got := matcher.WindowsProduct(os); got != product {
		t.Fatalf("product %q", got)
	}
	server := inventory.OS{Family: "windows", Build: "10.0.26100.1", Variant: "Server Core", Arch: "amd64"}
	if got := matcher.WindowsProduct(server); got != "windows server 2025 (server core installation)" {
		t.Fatalf("server %q", got)
	}
	rec := func(id, fixed string) advisory.Record {
		return advisory.Record{Package: product, ID: id, Status: advisory.Fixed, Fixed: fixed}
	}
	data := loader(nil, set("msrc",
		rec("CVE-older", "10.0.26100.6000"), // delivered by an earlier KB: superseded, installed
		rec("CVE-current", "10.0.26100.6899"),
		rec("CVE-newer", "10.0.26100.7000"),
		rec("CVE-hotpatch", "10.0.26100.6850"), rec("CVE-hotpatch", "10.0.26100.6950"),
		rec("CVE-other-line", "10.0.26200.9999"),
	))
	r := matcher.Match(inventory.Inventory{OS: os}, data, now)
	if got := keys(r); !slices.Equal(got, []string{"known-vulnerability:CVE-newer host:windows:" + product + "@10.0.26100.6899"}) {
		t.Fatalf("got %v", got)
	}
	short := os
	short.Build = "10.0.26100"
	if got := checkStatus(matcher.Match(inventory.Inventory{OS: short}, data, now), "vulnerabilities:os"); len(got) != 1 || !strings.HasPrefix(got[0], "failed") {
		t.Fatalf("%v", got)
	}
	unknown := os
	unknown.Version = "99H9"
	if got := checkStatus(matcher.Match(inventory.Inventory{OS: unknown}, data, now), "vulnerabilities:os"); len(got) != 1 {
		t.Fatalf("%v", got)
	}
}

// Microsoft's data is held, so a Windows system is not checked, which is never a pass.
func TestWindowsIsNotCheckedWhileItsSourceIsHeld(t *testing.T) {
	inv := inventory.Inventory{OS: inventory.OS{Family: "windows", Build: "10.0.26100.6899", Version: "24H2", Arch: "amd64"}}
	r := matcher.Match(inv, loader(nil, set("msrc")), now)
	if got := checkStatus(r, "data:msrc"); len(got) != 1 || !strings.HasPrefix(got[0], "failed") || !strings.Contains(got[0], "not checked") || len(r.Data) != 0 {
		t.Fatalf("%v %+v", got, r.Data)
	}
}

func TestMacOS(t *testing.T) {
	rec := func(id, fixed, published string) advisory.Record {
		return advisory.Record{Package: "macos", ID: id, Status: advisory.Fixed, Fixed: fixed, Published: published}
	}
	d := set("cve",
		rec("CVE-1", "26.7", "2026-12-01"), rec("CVE-1", "15.7", "2026-12-01"),
		// Fixed within the running line.
		rec("CVE-2", "26.1", "2026-10-01"),
		// Named only for an older line, and published before macOS 26 existed.
		rec("CVE-3", "15.4", "2025-03-31"),
		// Named only for an older line, published after it: nothing says.
		rec("CVE-4", "15.7", "2026-06-01"),
	)
	d.Releases = []advisory.Release{{Version: "26", Date: "2025-09-15"}, {Version: "26.7.1", Date: "2026-12-21"}, {Version: "26.7", Date: "2026-12-01"}, {Version: "15.7", Date: "2026-12-01"}}
	inv := inventory.Inventory{OS: inventory.OS{Family: "darwin", ID: "macos", Version: "26.2", Arch: "arm64"}}
	r := matcher.Match(inv, loader(nil, d), now)
	want := []string{
		"host:security-update-missing host:macos:macos@26.2",
		"host:undetermined:macos-release-line host:macos:macos@26.2",
		"known-vulnerability:CVE-1 host:macos:macos@26.2",
	}
	if got := keys(r); !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
	if f := get(t, r, "host:undetermined:macos-release-line"); !strings.Contains(f.Detail, "CVE-4") || strings.Contains(f.Detail, "CVE-3") {
		t.Fatal(f.Detail)
	}
	inv.OS.Version = "14.0"
	if got := checkStatus(matcher.Match(inv, loader(nil, d), now), "vulnerabilities:os"); len(got) != 1 {
		t.Fatalf("%v", got)
	}
}

func TestUpstreamInstallsAgainstCVERecords(t *testing.T) {
	d := set("cve",
		advisory.Record{Package: "openssl", ID: "CVE-1", Status: advisory.Fixed, Introduced: "1.1.1", Fixed: "1.1.1za"},
		advisory.Record{Package: "python", ID: "CVE-2", Status: advisory.Fixed, Introduced: "3.13.0a1", Fixed: "3.13.0rc2"},
		advisory.Record{Package: "php", ID: "CVE-3", Status: advisory.Fixed, Introduced: "8.3.0", Fixed: "8.3.8", Default: true},
		advisory.Record{Package: "php", ID: "CVE-4", Status: advisory.Fixed, Introduced: "8.3.0", Fixed: "8.3.8", OS: "windows"},
	)
	tool := func(name, version string) inventory.Component {
		return inventory.Component{Kind: inventory.KindTool, Ecosystem: "tool", Name: name, Version: version, Origin: "manual", Evidence: "test"}
	}
	match := func(c inventory.Component) []string {
		return keys(matcher.Match(inventory.Inventory{OS: debian, Components: []inventory.Component{c}}, loader(nil, d), now))
	}
	for _, c := range []struct {
		name, version string
		want          []string
	}{
		{"openssl", "1.1.1w", []string{"known-vulnerability:CVE-1 host:tool:openssl@1.1.1w"}},
		{"openssl", "1.1.1zb", nil},
		{"python", "3.13.0b3", []string{"known-vulnerability:CVE-2 host:tool:python@3.13.0b3"}},
		{"python", "3.13.0", nil},
		{"php", "8.3.7", []string{"known-vulnerability:CVE-3 host:tool:php@8.3.7"}},
		{"php", "8.3.8", nil},
		// An unlisted older line of a publisher that counts unlisted versions.
		{"php", "7.4.33", []string{"host:undetermined:CVE-3 host:tool:php@7.4.33"}},
	} {
		if got := match(tool(c.name, c.version)); !slices.Equal(got, c.want) {
			t.Errorf("%s %s: %v", c.name, c.version, got)
		}
	}
	// Without the optional feed the tool is unchecked, not clean.
	r := matcher.Match(inventory.Inventory{OS: debian, Components: []inventory.Component{tool("git", "2.40.0")}}, loader(nil), now)
	if len(checkStatus(r, "vulnerabilities:unmatched")) != 1 {
		t.Fatalf("%+v", r.Checks)
	}
}

func TestModuleStreamsDoNotReplaceEachOther(t *testing.T) {
	rhel := inventory.OS{Family: "linux", ID: "rhel", Version: "9.5", Arch: "amd64"}
	data := loader(nil, set("rhel:9",
		advisory.Record{Package: "nodejs", ID: "CVE-1", Status: advisory.Fixed, Fixed: "1:18.20.0-1.module+el9.4.0+1+a"},
		advisory.Record{Package: "nodejs", ID: "CVE-2", Status: advisory.Fixed, Fixed: "1:20.20.0-1.module+el9.4.0+2+b"},
	))
	match := func(version string) []string {
		c := inventory.Component{Kind: inventory.KindPackage, Ecosystem: "rpm", Name: "nodejs", Version: version, Evidence: "rpm"}
		return keys(matcher.Match(inventory.Inventory{OS: rhel, Components: []inventory.Component{c}}, data, now))
	}
	if got := match("1:20.11.0-1.module+el9.3.0+1+c"); !slices.Equal(got, []string{"known-vulnerability:CVE-2 host:rpm:nodejs@1:20.11.0-1.module+el9.3.0+1+c"}) {
		t.Fatal(got)
	}
	if got := match("1:16.20.2-8.el9_4"); got != nil {
		t.Fatal(got)
	}
}

func TestLibraries(t *testing.T) {
	lib := func(eco, name, version string) inventory.Component {
		return inventory.Component{Kind: inventory.KindLibrary, Ecosystem: eco, Name: name, Version: version, Evidence: "test"}
	}
	data := loader(nil,
		set("osv:pypi", advisory.Record{Package: "pyyaml", ID: "CVE-1", Status: advisory.Fixed, Fixed: "5.4"}),
		set("osv:golang", advisory.Record{Package: "stdlib", ID: "CVE-2", Status: advisory.Fixed, Introduced: "1.26.0-0", Fixed: "1.26.3"}),
		set("osv:maven", advisory.Record{Package: "org.apache.logging.log4j:log4j-core", ID: "CVE-3", Status: advisory.Fixed, Introduced: "2.0-beta9", Fixed: "2.15.0"}),
	)
	inv := inventory.Inventory{OS: debian, Components: []inventory.Component{
		lib("pypi", "PyYAML", "5.3.1"), lib("golang", "stdlib", "v1.26.1"),
		lib("maven", "org.apache.logging.log4j:log4j-core", "2.14.1"),
		// The same name in another ecosystem is another package.
		lib("npm", "pyyaml", "1.0.0"),
		lib("maven", "unversioned", ""),
	}}
	r := matcher.Match(inv, data, now)
	want := []string{
		"known-vulnerability:CVE-1 pkg:pypi/pyyaml@5.3.1",
		"known-vulnerability:CVE-2 pkg:golang/stdlib@v1.26.1",
		"known-vulnerability:CVE-3 pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
	}
	if got := keys(r); !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
	// npm data is missing, which fails rather than reads as clean.
	if got := checkStatus(r, "data:osv:npm"); len(got) != 1 || !strings.HasPrefix(got[0], "failed") {
		t.Fatalf("%v", got)
	}
	if got := checkStatus(r, "vulnerabilities:unmatched"); len(got) != 1 {
		t.Fatalf("%v", got)
	}
}

// A copy of a held source that is still on disk is not read, and the scan does not pass.
func TestHeldSourceIsNeitherReadNorSafe(t *testing.T) {
	inv := inventory.Inventory{OS: inventory.OS{Family: "linux", ID: "arch"}, Components: []inventory.Component{
		{Kind: inventory.KindPackage, Ecosystem: "alpm", Name: "curl", Version: "8.0-1", Evidence: "pacman"},
	}}
	r := matcher.Match(inv, loader(nil, set("arch", advisory.Record{Package: "curl", ID: "CVE-1", Status: advisory.Open})), now)
	if len(r.Findings) != 0 || len(r.Data) != 0 {
		t.Fatalf("%+v %+v", r.Findings, r.Data)
	}
	if !slices.ContainsFunc(r.Checks, func(c inventory.Check) bool {
		return c.Name == "data:arch" && c.Status == inventory.StatusFailed && strings.Contains(c.Detail, "no license")
	}) {
		t.Fatalf("%+v", r.Checks)
	}
}

func rpm(name, version, source string) inventory.Component {
	return inventory.Component{Kind: inventory.KindPackage, Ecosystem: "rpm", Name: name, Version: version,
		Source: name, SourceVersion: version, BuildSource: source, Evidence: "rpm database"}
}

func TestRPMUnfixedStates(t *testing.T) {
	inv := inventory.Inventory{OS: inventory.OS{Family: "linux", ID: "rocky", Version: "9.5"}, Components: []inventory.Component{
		rpm("openssl", "1:3.2.2-6.el9", "openssl"),
		rpm("openssl-libs", "1:3.2.2-6.el9", "openssl"),
		rpm("kernel-headers", "5.14.0-503.el9", "kernel"),
		rpm("kernel-core", "5.14.0-503.el9", "kernel"),
		rpm("nodejs", "1:20.1.0-1.module+el9", "nodejs"),
	}}
	source := advisory.SourceKey("openssl")
	r := matcher.Match(inv, loader(nil, set("rocky:9",
		// Listed as unfixed, and the installed build has the fix.
		advisory.Record{Package: "openssl", ID: "CVE-1", Status: advisory.Fixed, Fixed: "1:3.0-1.el9"},
		advisory.Record{Package: "openssl", ID: "CVE-1", Status: advisory.Open},
		advisory.Record{Package: source, ID: "CVE-1", Status: advisory.Investigating},
		advisory.Record{Package: source, ID: "CVE-2", Status: advisory.Investigating, Severity: "critical"},
		advisory.Record{Package: "openssl-libs", ID: "CVE-3", Status: advisory.Potential, Severity: "critical"},
		advisory.Record{Package: advisory.SourceKey("kernel"), ID: "CVE-4", Status: advisory.Investigating},
		advisory.Record{Package: "kernel-core", ID: "CVE-5", Status: advisory.Open},
		advisory.Record{Package: advisory.ModuleKey("nodejs", "20"), ID: "CVE-6", Status: advisory.Open},
		advisory.Record{Package: advisory.ModuleKey("nodejs", "18"), ID: "CVE-7", Status: advisory.Open},
	)), now)
	got := keys(r)
	slices.Sort(got)
	want := []string{"host:potential:CVE-3", "host:under-investigation:CVE-2", "known-vulnerability:CVE-6"}
	var ids []string
	for _, f := range r.Findings {
		ids = append(ids, f.ID)
		if f.Advisory.Status != advisory.Open && f.Severity != finding.SeverityInfo {
			t.Errorf("%s: unconfirmed must not be rated: %v", f.ID, f.Severity)
		}
	}
	slices.Sort(ids)
	if !slices.Equal(ids, want) {
		t.Fatalf("%v (%v)", ids, got)
	}
}

// Red Hat fixes each minor release separately.
func TestRPMMinorStreamFix(t *testing.T) {
	fix := func(id, version string) advisory.Record {
		return advisory.Record{Package: "openssh", ID: id, Status: advisory.Fixed, Fixed: version}
	}
	data := loader(nil, set("rhel:9",
		fix("CVE-1", "8.7p1-49.el9_7"), fix("CVE-1", "9.9p1-7.el9_8"),
		// The first fix of the stream was incomplete.
		fix("CVE-2", "8.7p1-40.el9_7"), fix("CVE-2", "8.7p1-50.el9_7"), fix("CVE-2", "9.9p1-7.el9_8"),
	))
	rhel := inventory.OS{Family: "linux", ID: "rhel", Version: "9.7"}
	for version, want := range map[string][]string{
		"8.7p1-49.el9_7": {"CVE-2"},
		"8.7p1-48.el9_7": {"CVE-1", "CVE-2"},
		"8.7p1-50.el9_7": nil,
		// Another stream, or none, is compared with every fix.
		"8.7p1-60.el9_6": {"CVE-1", "CVE-2"},
		"8.7p1-60.el9":   {"CVE-1", "CVE-2"},
	} {
		r := matcher.Match(inventory.Inventory{OS: rhel, Components: []inventory.Component{rpm("openssh", version, "openssh")}}, data, now)
		var got []string
		for _, key := range keys(r) {
			id, _, _ := strings.Cut(strings.TrimPrefix(key, "known-vulnerability:"), " ")
			got = append(got, id)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", version, got, want)
		}
	}
}

// A fix an advisory states for a source build covers the binaries it does not list, as
// long as they are versioned as the source is.
func TestRPMSourceBuildFix(t *testing.T) {
	data := loader(nil, set("rocky:9",
		advisory.Record{Package: advisory.SourceKey("cups"), ID: "CVE-1", Status: advisory.Fixed, Fixed: "1:2.3.3op2-39.el9"}))
	for version, want := range map[string]int{
		"1:2.3.3op2-16.el9": 1,
		"1:2.3.3op2-39.el9": 0,
		// Another version line cannot be told apart from a subpackage's own.
		"1:1.12-16.el9": 0,
	} {
		inv := inventory.Inventory{OS: inventory.OS{Family: "linux", ID: "rocky", Version: "9.5"},
			Components: []inventory.Component{rpm("cups", version, "cups")}}
		if r := matcher.Match(inv, data, now); len(r.Findings) != want {
			t.Errorf("%s: %+v", version, r.Findings)
		}
	}
}

// apk orders two builds of one release by their commit hashes as text, which says
// nothing about which holds a fix.
func TestAPKCommitHashesDecideNothing(t *testing.T) {
	data := loader(nil, set("alpine:v3.20", advisory.Record{Package: "curl", ID: "CVE-1", Status: advisory.Fixed, Fixed: "8.0_git2~9f00-r0"}))
	for version, want := range map[string]struct{ findings, unchecked int }{
		"8.0_git2~1a2b-r0": {0, 1},
		"8.0_git2~9f00-r0": {0, 0},
		"8.0_git1~ffff-r0": {1, 0},
	} {
		inv := inventory.Inventory{OS: inventory.OS{Family: "linux", ID: "alpine", Version: "3.20.3"},
			Components: []inventory.Component{{Kind: inventory.KindPackage, Ecosystem: "apk", Name: "curl", Version: version, Evidence: "apk"}}}
		r := matcher.Match(inv, data, now)
		if got := checkStatus(r, "vulnerabilities:unmatched"); len(r.Findings) != want.findings || len(got) != want.unchecked {
			t.Errorf("%s: %+v %v", version, r.Findings, got)
		}
	}
}

func TestBackportsBuildIsNotCalledClean(t *testing.T) {
	inv := inventory.Inventory{OS: debian, Components: []inventory.Component{deb("curl", "8.20.0-1~bpo13+1", "curl")}}
	r := matcher.Match(inv, loader(nil, set("debian:trixie",
		advisory.Record{Package: "curl", ID: "CVE-2026-1", Fixed: "8.14.1-2+deb13u3", Status: advisory.Fixed})), now)
	if got := checkStatus(r, "vulnerabilities:unmatched"); len(got) != 1 || !strings.Contains(got[0], "backports") {
		t.Fatalf("checks = %v", got)
	}
}

func TestASourceListingDoesNotRepeatItsBinaries(t *testing.T) {
	rpm := func(name string) inventory.Component {
		return inventory.Component{Kind: inventory.KindPackage, Ecosystem: "rpm", Name: name, Version: "3.12.13-1.el10", BuildSource: "python3.12"}
	}
	inv := inventory.Inventory{OS: inventory.OS{Family: "linux", ID: "rhel", Version: "10.1"}, Components: []inventory.Component{rpm("python3-libs")}}
	r := matcher.Match(inv, loader(nil, set("rhel:10",
		advisory.Record{Package: "python3-libs", ID: "CVE-2026-1", Status: advisory.Open},
		advisory.Record{Package: advisory.SourceKey("python3.12"), ID: "CVE-2026-1", Status: advisory.Open},
		advisory.Record{Package: advisory.SourceKey("python3.12"), ID: "CVE-2026-2", Status: advisory.Open},
	)), now)
	if got := keys(r); !slices.Equal(got, []string{
		"known-vulnerability:CVE-2026-1 host:rpm:python3-libs@3.12.13-1.el10",
		"known-vulnerability:CVE-2026-2 host:rpm:python3.12@3.12.13-1.el10",
	}) {
		t.Fatal(got)
	}
}

// dnf and zypper keep older kernels installed beside the running one.
func TestOlderRPMKernelsAreSummedUp(t *testing.T) {
	rpm := func(name, version, source string, running bool) inventory.Component {
		return inventory.Component{Kind: inventory.KindPackage, Ecosystem: "rpm", Name: name, Version: version, BuildSource: source, Running: running}
	}
	inv := inventory.Inventory{OS: inventory.OS{Family: "linux", ID: "rhel", Version: "10.1"}, Components: []inventory.Component{
		rpm("kernel-core", "6.12.0-1.el10", "kernel", false),
		rpm("kernel-modules", "6.12.0-1.el10", "kernel", false),
		rpm("kernel-core", "6.12.0-2.el10", "kernel", true),
		rpm("kernel-modules", "6.12.0-2.el10", "kernel", true),
	}}
	r := matcher.Match(inv, loader(nil, set("rhel:10",
		advisory.Record{Package: "kernel-core", ID: "CVE-2026-1", Fixed: "6.12.0-2.el10", Status: advisory.Fixed},
		advisory.Record{Package: "kernel-modules", ID: "CVE-2026-1", Fixed: "6.12.0-2.el10", Status: advisory.Fixed},
	)), now)
	// One finding for the version, and none per vulnerability.
	if len(r.Findings) != 1 || r.Findings[0].ID != "host:kernel-not-running" || r.Findings[0].Severity != finding.SeverityLow ||
		r.Findings[0].Subject != "host:rpm:kernel@6.12.0-1.el10" || r.Findings[0].Advisory != nil || !strings.Contains(r.Findings[0].Detail, "CVE-2026-1") {
		t.Fatalf("%+v", r.Findings)
	}
	if got := checkStatus(r, "vulnerabilities:kernel"); len(got) != 0 {
		t.Fatalf("checks = %v", got)
	}
}

// Booted back into the older kernel, with the fixed one still installed.
func TestRPMKernelAwaitingReboot(t *testing.T) {
	kernel := func(version string, running bool) inventory.Component {
		return inventory.Component{Kind: inventory.KindPackage, Ecosystem: "rpm", Name: "kernel-core", Version: version, BuildSource: "kernel", Running: running}
	}
	data := loader(nil, set("rhel:10", advisory.Record{Package: "kernel-core", ID: "CVE-2026-1", Fixed: "6.12.0-2.el10", Status: advisory.Fixed}))
	inv := inventory.Inventory{OS: inventory.OS{Family: "linux", ID: "rhel", Version: "10.1"},
		Components: []inventory.Component{kernel("6.12.0-1.el10", true), kernel("6.12.0-2.el10", false)}}
	r := matcher.Match(inv, data, now)
	if len(r.Findings) != 1 || r.Findings[0].Advisory == nil || !strings.Contains(r.Findings[0].Remediation, "Reboot") {
		t.Fatalf("%+v", r.Findings)
	}
}

func TestARangelessRecordDefersToAFixedOne(t *testing.T) {
	inv := inventory.Inventory{OS: debian, Components: []inventory.Component{
		{Kind: inventory.KindLibrary, Ecosystem: "golang", Name: "example.test/m", Version: "2.0.13"},
	}}
	r := matcher.Match(inv, loader(nil, set("osv:golang",
		advisory.Record{Package: "example.test/m", ID: "CVE-2026-1", Aliases: []string{"GO-2026-1"}, Fixed: "2.0.13", Status: advisory.Fixed},
		advisory.Record{Package: "example.test/m", ID: "CVE-2026-1", Aliases: []string{"GO-2026-1"}, Status: advisory.Open},
		advisory.Record{Package: "example.test/m", ID: "CVE-2026-2", Status: advisory.Open},
	)), now)
	if got := keys(r); len(got) != 1 || !strings.Contains(got[0], "CVE-2026-2") {
		t.Fatal(got)
	}
}

func TestNodeCVERecordsFillTheAdvisoryIndex(t *testing.T) {
	index := set("nodejs", advisory.Record{Package: "node", ID: "CVE-1", Status: advisory.Fixed, Introduced: "22.0.0", Fixed: "22.23.2"})
	feed := set("cve",
		// The index has this one and names no release of 20, so its record is not used.
		advisory.Record{Package: "node", ID: "CVE-1", Status: advisory.Fixed, Fixed: "22.23.2"},
		advisory.Record{Package: "node", ID: "CVE-2", Status: advisory.Fixed, Fixed: "22.23.5"},
	)
	inv := inventory.Inventory{OS: inventory.OS{Family: "linux", ID: "debian"}, Components: []inventory.Component{
		{Kind: inventory.KindTool, Name: "node", Version: "20.20.2", Origin: "binary"}}}
	r := matcher.Match(inv, loader(nil, index, feed), now)
	if got := keys(r); !slices.Contains(got, "known-vulnerability:CVE-2 host:tool:node@20.20.2") ||
		slices.Contains(got, "known-vulnerability:CVE-1 host:tool:node@20.20.2") {
		t.Fatalf("got %v", got)
	}
	without := matcher.Match(inv, loader(nil, index), now)
	if got := checkStatus(without, "data:cve"); len(got) != 1 || !strings.Contains(got[0], "can lag") {
		t.Fatalf("%v %+v", got, without.Checks)
	}
}
