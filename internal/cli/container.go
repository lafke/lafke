package cli

import (
	"bytes"
	"fmt"
	"github.com/lafke/lafke/internal/exceptions"
	"github.com/lafke/lafke/internal/external"
	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/policy"
	p "github.com/lafke/lafke/pkg/policy"
	"github.com/spf13/cobra"
	"time"
)

func scanImage(cmd *cobra.Command, image string, archive bool, net p.Network) (finding.Report, error) {
	if net.ResolvedMode() != p.ModeOffline && net.ResolvedMode() != p.ModeAllowAll {
		return finding.New("container", nil), fmt.Errorf("container database access requires --network allow-all, or use --offline with a local archive")
	}
	args := []string{"image", "--format", "sarif", "--scanners", "vuln,secret", "--exit-code", "0"}
	if archive {
		args = append(args, "--input", image)
	} else {
		if net.ResolvedMode() != p.ModeAllowAll {
			return finding.New("container", nil), fmt.Errorf("image registry access requires --network allow-all; use --archive for offline input")
		}
		args = append(args, "--", image)
	}
	if net.ResolvedMode() == p.ModeOffline {
		args = append([]string{"image", "--offline-scan", "--skip-db-update", "--skip-java-db-update"}, args[1:]...)
	}
	raw, e := external.Run(cmd.Context(), "trivy", args...)
	if e != nil {
		return finding.New("container", []finding.Finding{{ID: "container:analysis-incomplete", Severity: finding.SeverityHigh, Subject: image, Title: "Container scan did not complete", Remediation: "Install Trivy and its vulnerability database, then retry."}}), e
	}
	found, e := finding.ReadSARIF(bytes.NewReader(raw))
	if e != nil {
		found = append(found, finding.Finding{ID: "container:analysis-incomplete", Severity: finding.SeverityHigh, Title: "Trivy did not produce valid SARIF", Subject: image})
	}
	return finding.New("container", found), e
}
func newContainerCommand(opts *options) *cobra.Command {
	var archive, registryAuth bool
	var fail, scanner, platform string
	var statements vexInput
	var signed signatureInput
	c := &cobra.Command{Use: "container IMAGE", Short: "Scan a container image with Trivy or with lafke's own analysis", Long: `Scan a container image.

--scanner trivy (the default) runs an installed Trivy, as before. --scanner native
uses lafke's own analysis, which needs no other program: it reads an image archive
(docker save or OCI), an OCI layout directory, or with --network allow-all a public
registry image, verifies every digest, and applies the layers without running or
extracting anything. Advisories come from the local database (lafke host db update).

--registry-auth reads a private image with the login Docker stored for its registry, in
config.json or through a docker-credential-* helper. It is sent only to that registry
and the token service it names.

For a registry image, --signature-key, or --signature-identity with
--signature-issuer, also requires a cosign signature of the digest by that signer:
a Sigstore bundle attached as a referrer, or the .sig tag. A missing or rejected
signature is a critical finding. Archives cannot be verified this way.`, Args: cobra.ExactArgs(1), RunE: func(c *cobra.Command, a []string) error {
		switch scanner {
		case "native":
			return nativeImageScan(c, opts, a[0], platform, fail, statements, signed, archive, registryAuth)
		case "trivy":
			if registryAuth {
				return opErr(fmt.Errorf("--registry-auth needs --scanner native; Trivy reads Docker's credentials itself"))
			}
			if platform != "" {
				return opErr(fmt.Errorf("--platform needs --scanner native"))
			}
			if statements.given() {
				return opErr(fmt.Errorf("--vex needs --scanner native"))
			}
			if signed.given() {
				return opErr(fmt.Errorf("signature verification needs --scanner native"))
			}
		default:
			return opErr(fmt.Errorf("unknown scanner %q: use trivy or native", scanner))
		}
		sev, e := finding.ParseSeverity(fail)
		if e != nil {
			return opErr(e)
		}
		pol, e := policy.LoadWithProfile(opts.policy, opts.profile)
		if e != nil {
			return opErr(e)
		}
		net, e := scanOptions(opts, pol)
		if e != nil {
			return e
		}
		accepted, e := exceptions.Load(exceptions.Path(".", opts.exceptions))
		if e != nil {
			return opErr(e)
		}
		r, scanErr := scanImage(c, a[0], archive, net)
		r = exceptions.Apply(r, accepted, time.Now().UTC())
		if e := finding.Write(c.OutOrStdout(), r, opts.format); e != nil {
			return opErr(e)
		}
		if scanErr != nil {
			return opErr(scanErr)
		}
		if !opts.noFail && r.AtLeast(sev) > 0 {
			return trustErr("container findings at or above %s", sev)
		}
		return nil
	}}
	statements.flags(c)
	signed.flags(c)
	c.Flags().BoolVar(&archive, "archive", false, "treat IMAGE as a local image archive")
	c.Flags().BoolVar(&registryAuth, "registry-auth", false, "with --scanner native, use the login Docker stored for the image's registry")
	c.Flags().StringVar(&fail, "fail-on", "high", "severity threshold")
	c.Flags().StringVar(&scanner, "scanner", "trivy", "analysis to use: trivy or native")
	c.Flags().StringVar(&platform, "platform", "", "with --scanner native, the image to analyze, such as linux/arm64")
	return c
}
