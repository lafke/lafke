package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/image"
	"github.com/lafke/lafke/internal/signature"
	"github.com/spf13/cobra"
)

// signatureInput is who must have signed a registry image.
type signatureInput struct {
	key, identity, issuer, root string
	attestations                []string
}

// attestationTypes are the short names --require-attestation accepts, each met by any
// of its predicate types.
var attestationTypes = map[string][]string{
	"slsa":      {"https://slsa.dev/provenance/v1", "https://slsa.dev/provenance/v0.2"},
	"spdx":      {"https://spdx.dev/Document"},
	"cyclonedx": {"https://cyclonedx.org/bom"},
}

func (s *signatureInput) flags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&s.key, "signature-key", "", "require a cosign signature by this PEM public key")
	cmd.Flags().StringVar(&s.identity, "signature-identity", "", "require a keyless signature by this certificate identity")
	cmd.Flags().StringVar(&s.issuer, "signature-issuer", "", "the OIDC issuer of --signature-identity")
	cmd.Flags().StringVar(&s.root, "trusted-root", "", "Sigstore trusted root file for keyless signatures (default: fetched through TUF)")
	cmd.Flags().StringArrayVar(&s.attestations, "require-attestation", nil, "also require an attestation by the same signer: slsa, spdx, cyclonedx or a predicate type (repeatable)")
}

func (s signatureInput) given() bool {
	return s.key != "" || s.identity != "" || s.issuer != "" || s.root != "" || len(s.attestations) > 0
}

// check validates the flags before anything is downloaded.
func (s signatureInput) check(archive bool) (signature.Signer, error) {
	var signer signature.Signer
	keyless := s.identity != "" || s.issuer != ""
	for _, want := range s.attestations {
		if attestationTypes[want] == nil && !strings.HasPrefix(want, "https://") {
			return signer, fmt.Errorf("--require-attestation %q: use slsa, spdx, cyclonedx or a predicate type URL", want)
		}
	}
	switch {
	case archive:
		return signer, errors.New("image signatures are read from the registry; they cannot be verified for --archive")
	case s.key != "" && !keyless && s.root == "":
		key, err := signature.LoadKey(s.key)
		if err != nil {
			return signer, fmt.Errorf("--signature-key: %w", err)
		}
		signer.Key = key
	case s.key == "" && s.identity != "" && s.issuer != "":
		signer.Identity, signer.Issuer = s.identity, s.issuer
	default:
		return signer, errors.New("give --signature-key, or --signature-identity with --signature-issuer")
	}
	return signer, nil
}

// verifyImage adds the outcome of signature verification to a report. A missing and
// a rejected signature are both findings, so a gate on any severity fails.
func (s signatureInput) verifyImage(ctx context.Context, registry image.Registry, img *image.Image, signer signature.Signer, report *finding.Report) error {
	v, err := registry.Signatures(ctx, img, signer, signature.Verifier{Root: signature.Trusted(s.root, false)})
	if err != nil {
		return fmt.Errorf("image signature: %w", err)
	}
	check := finding.Check{Name: "image-signature", Status: inventory.StatusComplete}
	if v.Verified {
		check.Detail = fmt.Sprintf("%s verified: %s by %s", v.Digest, v.Method, v.Signer)
		if len(v.Attestations) > 0 {
			check.Detail += "; attestations by the same signer: " + strings.Join(v.Attestations, ", ")
		}
	} else {
		check.Status = inventory.StatusFailed
		check.Detail = fmt.Sprintf("%s not verified (%d signature(s) found): %s", v.Digest, v.Found, v.Reason)
		report.Findings = append(slices.Clone(report.Findings), finding.Finding{
			ID: "image:signature-unverified", Severity: finding.SeverityCritical, Subject: "image:" + img.Reference,
			Title: "Image signature was not verified", Detail: check.Detail,
			Remediation: "Do not deploy this digest until a signature by the expected signer verifies.",
		})
	}
	report.Scan.Checks = append(report.Scan.Checks, check)
	s.requireAttestations(v, "image:"+img.Reference, report)
	report.Scan.Status = finding.ScanStatus(report.Scan.Checks)
	report.Findings = finding.New(report.Tool, report.Findings).Findings
	return nil
}

// requireAttestations tells apart a statement that is absent, one about another
// subject, one the required signer did not sign and one that verified. What a
// verified statement says is not evaluated.
func (s signatureInput) requireAttestations(v image.Verification, subject string, report *finding.Report) {
	for _, want := range s.attestations {
		types := attestationTypes[want]
		if types == nil {
			types = []string{want}
		}
		stored := func(list []string) bool {
			return slices.ContainsFunc(types, func(t string) bool { return slices.Contains(list, t) })
		}
		check := finding.Check{Name: "image-attestation:" + want, Status: inventory.StatusComplete,
			Detail: v.Digest + ": stored; names this digest; signed by the required signer; predicate content not evaluated"}
		if !stored(v.Attestations) {
			check.Status = inventory.StatusFailed
			switch {
			case stored(v.Rejected):
				check.Detail = v.Digest + ": stored; names this digest; no signature by the required signer verifies"
			case stored(v.Elsewhere):
				check.Detail = v.Digest + ": stored, but it names another subject than this digest"
			default:
				check.Detail = v.Digest + ": no such attestation is stored with it"
			}
			report.Findings = append(slices.Clone(report.Findings), finding.Finding{
				ID: "image:attestation-missing", Severity: finding.SeverityCritical, Subject: subject,
				Title: "Required attestation was not verified: " + want, Detail: check.Detail,
				Remediation: "Do not deploy this digest until the expected signer attests it.",
			})
		}
		report.Scan.Checks = append(report.Scan.Checks, check)
	}
}
