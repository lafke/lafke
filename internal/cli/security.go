package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/lafke/lafke/internal/audit"
	"github.com/lafke/lafke/internal/coverage"
	"github.com/lafke/lafke/internal/dast"
	"github.com/lafke/lafke/internal/ecosystem"
	"github.com/lafke/lafke/internal/exceptions"
	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/history"
	"github.com/lafke/lafke/internal/organization"
	"github.com/lafke/lafke/internal/policy"
	"github.com/lafke/lafke/internal/progress"
	"github.com/lafke/lafke/internal/runrecord"
	"github.com/lafke/lafke/internal/scanner"
	"github.com/lafke/lafke/internal/workspace"
	pkgpolicy "github.com/lafke/lafke/pkg/policy"
	"github.com/spf13/cobra"
)

func newSecurityCommand(opts *options) *cobra.Command {
	var failOn string
	var assumeParams bool
	var source sourceOptions
	var imports []string
	var targets []string
	var dastTimeout time.Duration
	var inventories []string
	var awsRegion, awsProfile string
	var coverageOutput string
	var recordPath, scopeID string
	var orgFile, serviceID, orgDate string
	var gitHistory, scanHost bool
	var recursiveDependencies bool
	var scopes cloudScopes
	cmd := &cobra.Command{
		Use:   "security [path]",
		Short: "Audit dependencies, source code, secrets, and infrastructure together",
		Long: `Run dependency auditing and offline source, secret, and infrastructure analysis
in one severity-ranked report. The machine itself is scanned only with --host.
By default, dependency checks use the supported lockfiles in
the project directory. Use --recursive-dependencies to audit nested projects
under the same network policy. No lafke.lock is required or written. If none is found,
the report explicitly marks dependency analysis as unchecked. Use --import to
include other scanners' SARIF results, or --target for opt-in live HTTP checks
(requires allow-all network mode). Exceptions and --fail-on apply to the
combined report. Operational failures still exit 2, even with --no-fail.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			threshold, err := finding.ParseSeverity(failOn)
			if err != nil {
				return opErr(err)
			}
			pol, err := policy.LoadWithProfile(opts.policy, opts.profile)
			if err != nil {
				return opErr(err)
			}
			net, err := scanOptions(opts, pol)
			if err != nil {
				return err
			}
			if err := validateDAST(targets, dastTimeout, net); err != nil {
				return opErr(err)
			}
			if err := validateCSPM(awsRegion, awsProfile, net); err != nil {
				return opErr(err)
			}
			if err := scopes.validate(net); err != nil {
				return opErr(err)
			}
			var orgPolicy organization.Policy
			if orgFile != "" {
				orgPolicy, err = loadOrganization(orgFile)
				if err != nil {
					return opErr(err)
				}
				if _, err := organization.Evaluate(finding.New("security", nil), orgPolicy, serviceID, orgDate); err != nil {
					return opErr(err)
				}
				minimum, _ := finding.ParseSeverity(orgPolicy.Services[serviceID].FailOn)
				if minimum.Rank() < threshold.Rank() {
					threshold = minimum
				}
			} else if serviceID != "" || orgDate != "" {
				return opErr(fmt.Errorf("service and policy-date require org-policy"))
			}
			cooldown, err := parseAge("", pol.Rules.Health.MinReleaseAge)
			if err != nil {
				return opErr(err)
			}
			path := projectPath(args)
			accepted, err := exceptions.Load(exceptions.Path(path, opts.exceptions))
			if err != nil {
				return opErr(err)
			}
			analysis, err := source.analyze(cmd, path, assumeParams)
			if err != nil {
				return opErr(err)
			}
			if len(imports) > 0 {
				progress.Report(cmd.Context(), "security: importing SARIF reports")
			}
			external, err := importedFindings(cmd, path, imports)
			if err != nil {
				return opErr(err)
			}
			found := append(analysis.Findings, external...)
			var scanErr error
			projects, discoverErr := workspace.Discover(path)
			if discoverErr != nil {
				scanErr = fmt.Errorf("dependency project discovery failed: %w", discoverErr)
				found = append(found, finding.Finding{
					ID: "security:dependencies-incomplete", Severity: finding.SeverityHigh,
					Title:       "Could not enumerate dependency projects",
					Remediation: "Check directory permissions and retry.",
				})
				if len(ecosystem.Detect(path)) != 0 {
					projects = []string{"."}
				}
			}
			if len(projects) == 0 && discoverErr == nil {
				found = append(found, finding.Finding{
					ID: "security:dependencies-unchecked", Severity: finding.SeverityInfo,
					Title: "Dependencies were not checked", Detail: "No supported lockfile found in the project directories searched.",
					Remediation: "Generate a supported package-manager lockfile or check dependencies separately.",
				})
			}
			for _, project := range projects {
				if project != "." && !recursiveDependencies {
					found = append(found, finding.Finding{
						ID: "security:dependencies-unchecked", Severity: finding.SeverityInfo,
						Title: "Nested dependencies were not checked", Subject: project,
						Detail:      "The default dependency check covers the project root only.",
						Remediation: "Run security with --recursive-dependencies to include nested projects.",
					})
					continue
				}
				projectRoot := filepath.Join(path, filepath.FromSlash(project))
				result, err := scanner.Scan(cmd.Context(), scanner.Options{Attestations: opts.attestations, SignerKey: opts.signerKey,
					Path: projectRoot, Offline: opts.offline, Network: net, Policy: pol, Reachability: opts.reachability,
				})
				if err != nil {
					// Preserve source findings when a registry or dependency parser fails.
					scanErr = errors.Join(scanErr, fmt.Errorf("dependency analysis incomplete: %s: %w", project, err))
					found = append(found, finding.Finding{
						ID: "security:dependencies-incomplete", Severity: finding.SeverityHigh,
						Title: "Dependency analysis could not complete", Subject: project, Detail: dependencyFailureDetail(err),
						Remediation: "Fix the dependency lockfile or registry access and rerun security; see the command error for details.",
					})
				} else {
					dependencies := audit.RunWith(result.Document, audit.Options{
						MinReleaseAge: cooldown, InternalNames: pol.Rules.Health.InternalNames,
					})
					location := reportLocation(projectRoot, opts.lockPath)
					if abs, err := filepath.Abs(location); err == nil {
						location = filepath.ToSlash(abs)
					}
					// Source findings keep their own locations; dependency findings anchor
					// to the lockfile without assigning that location to the whole report.
					for _, f := range dependencies.Findings {
						if project != "." {
							f.DependencyProject = project
						}
						f.Location = &finding.Location{File: location, Line: 1}
						found = append(found, f)
					}
				}
			}
			if len(targets) > 0 {
				progress.Report(cmd.Context(), "security: checking live HTTP targets")
			}
			live, liveErr := scanDAST(cmd.Context(), targets, dastTimeout)
			found = append(found, live...)
			scanErr = errors.Join(scanErr, liveErr)
			if len(inventories) > 0 || awsRegion != "" {
				progress.Report(cmd.Context(), "security: checking cloud configuration")
			}
			cloud, cloudErr := scanCSPM(cmd.Context(), inventories, awsRegion, awsProfile)
			found = append(found, cloud...)
			scanErr = errors.Join(scanErr, cloudErr)
			if scopes.count() > 0 {
				progress.Report(cmd.Context(), "security: checking cloud scopes")
			}
			extra, extraErr := scopes.scan(cmd.Context())
			found = append(found, extra...)
			scanErr = errors.Join(scanErr, extraErr)
			if gitHistory {
				progress.Report(cmd.Context(), "security: scanning Git history for secrets")
				historical, e := history.Scan(cmd.Context(), history.Options{Path: path, Revision: "HEAD", MaxCommits: 1000, MaxBlobs: 10000})
				found = append(found, historical.Findings...)
				scanErr = errors.Join(scanErr, e)
			}
			var hostScan *finding.Scan
			if scanHost {
				hostReport, e := runHostScan(cmd.Context(), false, false, false)
				if e != nil {
					return opErr(e)
				}
				found = append(found, hostReport.Findings...)
				hostScan = hostReport.Scan
			}
			if abs, err := filepath.Abs(path); err == nil {
				finding.RelativeTo(found, abs)
			}
			progress.Report(cmd.Context(), "security: preparing report")
			report := exceptions.Apply(finding.New("security", found), accepted, time.Now().UTC())
			if orgFile != "" {
				governed, e := organization.Evaluate(report, orgPolicy, serviceID, orgDate)
				if e != nil {
					return opErr(e)
				}
				report = governed.Report
			}
			report.Scan = hostScan
			if recordPath != "" {
				digest, e := pkgpolicy.Fingerprint(pol)
				if e != nil {
					return opErr(e)
				}
				if orgFile != "" {
					digest = runrecord.Digest([]string{digest, runrecord.Digest(orgPolicy)})
				}
				if e := writeRunRecord(cmd, opts, path, recordPath, scopeID, report, scanErr == nil && !analysis.Incomplete(), digest); e != nil {
					return opErr(e)
				}
			}
			if coverageOutput != "" {
				summary := coverage.Build(report, targets, inventories, awsRegion)
				if analysis.Incomplete() {
					for i, scope := range summary.Scopes {
						if scope.Kind == "source" {
							summary.Scopes[i].State = "incomplete"
						}
					}
				}
				raw, err := json.MarshalIndent(summary, "", "  ")
				if err != nil {
					return opErr(err)
				}
				if err := os.WriteFile(coverageOutput, append(raw, '\n'), 0600); err != nil {
					return opErr(err)
				}
			}
			if err := source.write(cmd, opts, report, analysis); err != nil {
				return opErr(err)
			}
			if scanErr != nil {
				return opErr(scanErr)
			}
			if err := incompleteErr(report); err != nil {
				return err
			}
			if scanHost {
				// Host findings keep their prefix, so judge them as lafke host does.
				if err := scanIncompleteErr(finding.Report{Tool: "host", Findings: report.Findings}); err != nil {
					return err
				}
			}
			if !opts.noFail {
				if n := report.AtLeast(threshold); n > 0 {
					return trustErr("findings at or above %s: %d", threshold, n)
				}
			}
			return nil
		},
	}
	source.bind(cmd)
	cmd.Flags().BoolVar(&recursiveDependencies, "recursive-dependencies", false, "also audit nested dependency projects using the same network policy")
	cmd.Flags().StringVar(&failOn, "fail-on", "high", "exit 1 when an unaccepted finding meets this severity: critical, high, medium, low, or info")
	cmd.Flags().StringArrayVar(&imports, "import", nil, "include a SARIF 2.1.0 report from another scanner (repeatable; - reads stdin)")
	cmd.Flags().BoolVar(&assumeParams, "assume-params", false, "treat string parameters of otherwise uncalled Go functions as untrusted")
	cmd.Flags().StringArrayVar(&targets, "target", nil, "also inspect this live HTTP application URL (repeatable; requires --network allow-all)")
	cmd.Flags().DurationVar(&dastTimeout, "dast-timeout", dast.DefaultTimeout, "total DAST request timeout per target, including redirects")
	cmd.Flags().StringArrayVar(&inventories, "cloud-inventory", nil, "also inspect an AWS Config inventory JSON file (repeatable; works offline)")
	cmd.Flags().StringVar(&awsRegion, "aws-region", "", "collect recorded AWS Config resources through the AWS CLI in this region (requires allow-all)")
	cmd.Flags().StringVar(&awsProfile, "aws-profile", "", "AWS CLI profile for --aws-region")
	cmd.Flags().StringVar(&coverageOutput, "coverage-output", "", "write a JSON scope and incomplete-evidence summary")
	cmd.Flags().StringVar(&recordPath, "record", "", "write an integrity-checked scan record")
	cmd.Flags().StringVar(&scopeID, "scope-id", "", "stable project identity for comparable scan records")
	cmd.Flags().StringVar(&orgFile, "org-policy", "", "organization policy overlay")
	cmd.Flags().StringVar(&serviceID, "service", "", "service identity in organization policy")
	cmd.Flags().StringVar(&orgDate, "policy-date", "", "explicit organization policy evaluation date YYYY-MM-DD")
	cmd.Flags().BoolVar(&gitHistory, "git-history", false, "also scan reachable HEAD history for credential patterns")
	cmd.Flags().BoolVar(&scanHost, "host", false, "also scan this machine's installed software and settings (see lafke host)")
	scopes.bind(cmd)
	return cmd
}

// Keep raw transport errors out of machine-readable findings.
func dependencyFailureDetail(err error) string {
	if !errors.Is(err, scanner.ErrOSV) {
		return ""
	}
	var dns *net.DNSError
	var transport *net.OpError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "The OSV query timed out. Vulnerability status is unknown."
	case errors.Is(err, context.Canceled):
		return "The OSV query was cancelled. Vulnerability status is unknown."
	case errors.As(err, &dns):
		return "DNS resolution failed during the OSV query. Vulnerability status is unknown."
	case errors.As(err, &transport):
		return "The network connection failed during the OSV query. Vulnerability status is unknown."
	default:
		return "The OSV query failed. Vulnerability status is unknown."
	}
}
