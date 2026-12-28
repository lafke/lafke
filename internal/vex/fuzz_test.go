package vex_test

import (
	"bytes"
	"testing"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/vex"
)

// A received document is untrusted: it must not crash the scan or remove a finding.
func FuzzRead(f *testing.F) {
	f.Add([]byte(openVEXInput))
	f.Add([]byte(`{"bomFormat":"CycloneDX","vulnerabilities":[{"id":"CVE-2026-0001","affects":[{"ref":"pkg:%zz@@"}]}]}`))
	report := finding.New("host", []finding.Finding{{ID: "x", Advisory: &finding.Advisory{IDs: []string{"CVE-2026-0001"}}}})
	f.Fuzz(func(t *testing.T, raw []byte) {
		d, err := vex.Read("v", bytes.NewReader(raw))
		d.Verification = vex.VerificationUnsigned
		if err != nil {
			return
		}
		got := vex.Apply(report, func(finding.Finding) []string { return []string{"pkg:deb/debian/openssl@3.5.1-1"} },
			[]vex.Received{d})
		if len(got.Findings) != 1 {
			t.Fatal("finding removed")
		}
	})
}
