package cli

import (
	"strings"
	"testing"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/image"
)

func TestRequireAttestations(t *testing.T) {
	v := image.Verification{Digest: "sha256:x",
		Attestations: []string{"https://slsa.dev/provenance/v0.2"}, Rejected: []string{"https://spdx.dev/Document"}, Elsewhere: []string{"https://cyclonedx.org/bom"}}
	report := finding.Report{Scan: &finding.Scan{}}
	signatureInput{attestations: []string{"slsa", "spdx", "cyclonedx"}}.requireAttestations(v, "image:demo", &report)
	if len(report.Findings) != 2 || len(report.Scan.Checks) != 3 ||
		!strings.Contains(report.Findings[0].Detail, "no signature by the required signer") || !strings.Contains(report.Findings[1].Detail, "names another subject") {
		t.Fatalf("%+v %+v", report.Findings, report.Scan.Checks)
	}
	for _, s := range []signatureInput{{key: "k", attestations: []string{"sbom"}}, {attestations: []string{"slsa"}}} {
		if _, err := s.check(false); err == nil || !s.given() {
			t.Errorf("%+v: accepted", s)
		}
	}
}
