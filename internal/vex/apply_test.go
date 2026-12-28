package vex_test

import (
	"strings"
	"testing"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/vex"
)

const openVEXInput = `{"@context":"https://openvex.dev/ns/v0.2.0","author":"Vendor","timestamp":"2026-01-01T00:00:00Z","statements":[
{"vulnerability":{"name":"CVE-2026-0001"},"products":[{"@id":"pkg:deb/debian/openssl@3.5.1-1?arch=amd64"}],"status":"not_affected","justification":"vulnerable_code_not_present"}]}`

func TestApply(t *testing.T) {
	const installed = "pkg:deb/debian/openssl@3.5.1-1?arch=amd64&distro=debian-13"
	base := finding.New("host", []finding.Finding{{ID: "known-vulnerability:CVE-2026-0001", Severity: finding.SeverityHigh,
		Advisory: &finding.Advisory{IDs: []string{"CVE-2026-0001"}, Component: "openssl", Installed: "3.5.1-1"}}})

	for name, tc := range map[string]struct {
		from, to  string
		trusted   string
		installed []string
		suppress  bool
		annotated bool
	}{
		"trusted":               {trusted: "Vendor", suppress: true, annotated: true},
		"untrusted author":      {trusted: "Someone", annotated: true},
		"other version":         {from: "openssl@3.5.1-1", to: "openssl@3.5.0-1", trusted: "Vendor"},
		"no version":            {from: "openssl@3.5.1-1", to: "openssl", trusted: "Vendor"},
		"other distribution":    {from: "deb/debian", to: "deb/ubuntu", trusted: "Vendor"},
		"other architecture":    {from: "arch=amd64", to: "arch=arm64", trusted: "Vendor"},
		"other vulnerability":   {from: "CVE-2026-0001", to: "CVE-2026-0002", trusted: "Vendor"},
		"no justification":      {from: `,"justification":"vulnerable_code_not_present"`, to: "", trusted: "Vendor", annotated: true},
		"affected":              {from: `"not_affected"`, to: `"affected"`, trusted: "Vendor", annotated: true},
		"under investigation":   {from: `"not_affected"`, to: `"under_investigation"`, trusted: "Vendor", annotated: true},
		"one of two packages":   {trusted: "Vendor", installed: []string{installed, "pkg:deb/debian/libssl3@3.5.1-1"}, annotated: true},
		"unknown component":     {trusted: "Vendor", installed: []string{}},
		"statement not a purl":  {from: "pkg:deb/debian/openssl@3.5.1-1?arch=amd64", to: "openssl", trusted: "Vendor"},
		"subcomponents ignored": {from: `?arch=amd64"`, to: `?arch=amd64","subcomponents":[{"@id":"x"}]`, trusted: "Vendor"},
	} {
		d, err := vex.Read("v.json", strings.NewReader(strings.Replace(openVEXInput, tc.from, tc.to, 1)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		packages := tc.installed
		if packages == nil {
			packages = []string{installed}
		}
		d.Verification = ""
		if tc.trusted == d.Author {
			d.Verification = vex.VerificationUnsigned
		}
		got := vex.Apply(base, func(finding.Finding) []string { return packages }, []vex.Received{d})
		if len(got.Findings) != 1 {
			t.Fatalf("%s: finding removed", name)
		}
		f := got.Findings[0]
		if (f.Suppressed != nil) != tc.suppress || (f.VEX != nil) != tc.annotated {
			t.Errorf("%s: suppressed %+v, vex %+v", name, f.Suppressed, f.VEX)
		}
		if base.Findings[0].VEX != nil {
			t.Fatalf("%s: input changed", name)
		}
	}
}

func TestApplyNewestAndConflict(t *testing.T) {
	read := func(status, at string) vex.Received {
		body := strings.NewReplacer(`"not_affected"`, `"`+status+`"`, "2026-01-01", at).Replace(openVEXInput)
		d, err := vex.Read(status, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		d.Verification = vex.VerificationUnsigned
		return d
	}
	report := finding.New("host", []finding.Finding{{ID: "x", Advisory: &finding.Advisory{IDs: []string{"CVE-2026-0001"}}}})
	packages := func(finding.Finding) []string { return []string{"pkg:deb/debian/openssl@3.5.1-1?arch=amd64"} }
	for name, tc := range map[string]struct {
		documents []vex.Received
		suppress  bool
	}{
		"later fix":             {[]vex.Received{read("affected", "2026-01-01"), read("fixed", "2026-02-01")}, true},
		"later retraction":      {[]vex.Received{read("affected", "2026-03-01"), read("not_affected", "2026-02-01")}, false},
		"same date disagrees":   {[]vex.Received{read("not_affected", "2026-01-01"), read("affected", "2026-01-01")}, false},
		"other order disagrees": {[]vex.Received{read("affected", "2026-01-01"), read("not_affected", "2026-01-01")}, false},
	} {
		got := vex.Apply(report, packages, tc.documents)
		if (got.Findings[0].Suppressed != nil) != tc.suppress {
			t.Errorf("%s: %+v", name, got.Findings[0].VEX)
		}
	}
}

func TestReadCycloneDXAndRejects(t *testing.T) {
	d, err := vex.Read("c.json", strings.NewReader(`{"bomFormat":"CycloneDX","metadata":{"authors":[{"name":"Vendor"}]},
"components":[{"bom-ref":"a","purl":"pkg:npm/x@1.0.0"}],
"vulnerabilities":[{"id":"CVE-1","analysis":{"state":"not_affected","justification":"code_not_present"},"affects":[{"ref":"a"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	d.Verification = vex.VerificationUnsigned
	report := finding.New("artifact", []finding.Finding{{ID: "x", Advisory: &finding.Advisory{IDs: []string{"CVE-1"}}}})
	got := vex.Apply(report, func(finding.Finding) []string { return []string{"pkg:npm/x@1.0.0"} }, []vex.Received{d})
	if got.Findings[0].Suppressed == nil {
		t.Errorf("%+v", got.Findings[0].VEX)
	}
	for _, bad := range []string{"", "[]", `{"statements":[]}`} {
		if _, err := vex.Read("bad", strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
