package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/lafke/lafke/internal/artifact"
	"github.com/lafke/lafke/internal/exceptions"
	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/matcher"
	"github.com/lafke/lafke/internal/sbom"
	"github.com/spf13/cobra"
)

func newArtifactCommand(opts *options) *cobra.Command {
	var failOn string
	var statements vexInput
	cmd := &cobra.Command{
		Use:   "artifact <file or directory>",
		Short: "Scan built files for vulnerable dependencies and missing hardening",
		Long: `Scan built files: Go and Rust binaries, JAR and WAR archives, wheels, npm
package archives, .NET and other packages, and ELF, PE and Mach-O executables.

Only what a file records about itself is reported. A binary with no embedded
dependency list is reported as unknown, never as clean. Binary protections are
read from headers; whether the running system enforces them is not checked.

Nothing is executed, extracted to disk or sent anywhere, and no network is used.
Advisories come from the local database: lafke host db update --source libraries.

Exit status is 1 for findings at or above --fail-on and 2 when something that
should have been read could not.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFileScan(cmd, opts, failOn, statements, func(load matcher.Loader, now time.Time) (finding.Report, inventory.Inventory, error) {
				return artifact.Scan(cmd.Context(), args[0], artifact.Options{Load: load, Now: now, Limits: artifact.DefaultLimits()})
			})
		},
	}
	addFailOn(cmd, &failOn)
	statements.flags(cmd)
	return cmd
}

// writeObservedScan writes a scan report, or its components as an SBOM.
func writeObservedScan(w io.Writer, report finding.Report, inv inventory.Inventory, format, version string) error {
	switch spec := strings.ToLower(format); spec {
	case "cyclonedx", "spdx":
		return sbom.WriteObserved(w, spec, inventory.Snapshot(inv, report),
			sbom.Options{ToolVersion: version, Created: sbom.CreatedFromEnv(os.Getenv)})
	}
	if err := finding.Write(w, report, format); err != nil {
		return fmt.Errorf("%w (a scan also takes cyclonedx and spdx)", err)
	}
	return nil
}

// scanFunc runs one scan of files against the local advisory database.
type scanFunc func(load matcher.Loader, now time.Time) (finding.Report, inventory.Inventory, error)

func addFailOn(cmd *cobra.Command, failOn *string) {
	cmd.Flags().StringVar(failOn, "fail-on", "high", "exit 1 when an unaccepted finding meets this severity: critical, high, medium, low, or info")
}

// runFileScan is the flow artifact, rootfs and native container scans share: accepted
// findings, output and exit status are the same as for lafke host.
func runFileScan(cmd *cobra.Command, opts *options, failOn string, statements vexInput, scan scanFunc) error {
	threshold, err := finding.ParseSeverity(failOn)
	if err != nil {
		return opErr(err)
	}
	if _, err := hostNetwork(opts); err != nil {
		return err
	}
	documents, err := statements.load()
	if err != nil {
		return opErr(err)
	}
	store, err := hostStore()
	if err != nil {
		return opErr(err)
	}
	report, inv, err := scan(store.LoadPackages, time.Now().UTC())
	if err != nil {
		return opErr(err)
	}
	if opts.exceptions != "" {
		accepted, err := exceptions.Load(opts.exceptions)
		if err != nil {
			return opErr(err)
		}
		report = exceptions.Apply(report, accepted, time.Now().UTC())
	}
	report = applyVEX(report, inv, documents, statements.authors)
	if err := writeObservedScan(cmd.OutOrStdout(), report, inv, opts.format, toolVersion(cmd)); err != nil {
		return opErr(err)
	}
	if err := scanIncompleteErr(report); err != nil {
		return err
	}
	if !opts.noFail {
		if n := report.AtLeast(threshold); n > 0 {
			return trustErr("findings at or above %s: %d", threshold, n)
		}
	}
	return nil
}

// scanIncompleteErr fails a scan in which something that should have been read was not.
func scanIncompleteErr(report finding.Report) error {
	id := report.Tool + ":scan-incomplete"
	for _, f := range report.Findings {
		if f.ID == id && f.Suppressed == nil {
			return exitError{code: exitFail, msg: report.Tool + " scan incomplete: see " + id + " findings; what they cover is unknown, not safe"}
		}
	}
	return nil
}
