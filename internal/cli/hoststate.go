package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host"
	"github.com/lafke/lafke/internal/host/drift"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/spf13/cobra"
)

func inspectHost(ctx context.Context, runtime bool) (finding.Report, inventory.Inventory, error) {
	store, err := hostStore()
	if err != nil {
		return finding.Report{}, inventory.Inventory{}, err
	}
	report, inv := host.Inspect(ctx, host.Options{Runtime: runtime, Env: hostEnv(), Store: store, Now: time.Now().UTC()})
	return report, inv, nil
}

func readSnapshot(path string) (drift.Snapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return drift.Snapshot{}, err
	}
	defer f.Close()
	s, err := drift.Read(f)
	if err != nil {
		return s, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

func newHostSnapshotCommand(opts *options) *cobra.Command {
	var runtime bool
	cmd := &cobra.Command{
		Use:   "snapshot",
		Short: "Write what is installed and what was found, to compare later",
		Long: `Scan this machine and write the result as JSON on standard output, for
lafke host diff and lafke host --new-only. The file lists the installed software
and settings of this machine: keep it as private as the machine itself.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := hostNetwork(opts); err != nil {
				return err
			}
			report, inv, err := inspectHost(cmd.Context(), runtime)
			if err != nil {
				return opErr(err)
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", " ")
			if err := enc.Encode(drift.New(inv, report, time.Now())); err != nil {
				return opErr(err)
			}
			// The snapshot records its own gaps, so they do not fail the command.
			if report.Scan != nil && report.Scan.Status == finding.CheckFailed {
				fmt.Fprintln(cmd.ErrOrStderr(), "some checks could not run; a comparison will report them as unverified")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&runtime, "runtime", false, "record running processes and listening ports (Linux)")
	return cmd
}

func newHostDiffCommand(opts *options) *cobra.Command {
	return &cobra.Command{
		Use:   "diff BEFORE.json [AFTER.json]",
		Short: "Show what changed since a snapshot",
		Long: `Compare a snapshot with a later one, or with this machine now. A finding that
is gone is reported as fixed, removed or resolved only when the later scan could
look; otherwise it is unverified.`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			format := strings.ToLower(opts.format)
			if format != "" && format != "text" && format != "json" {
				return opErr(errors.New("host diff supports --format text or json"))
			}
			old, err := readSnapshot(args[0])
			if err != nil {
				return opErr(err)
			}
			var current drift.Snapshot
			if len(args) == 2 {
				if current, err = readSnapshot(args[1]); err != nil {
					return opErr(err)
				}
			} else {
				if _, err := hostNetwork(opts); err != nil {
					return err
				}
				report, inv, err := inspectHost(cmd.Context(), old.Report.Scan.Runtime != nil)
				if err != nil {
					return opErr(err)
				}
				current = drift.New(inv, report, time.Now())
			}
			return writeDrift(cmd.OutOrStdout(), drift.Compare(old, current), format)
		},
	}
}

func writeDrift(w io.Writer, d drift.Diff, format string) error {
	if format != "json" {
		drift.WriteText(w, d)
		return nil
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(d); err != nil {
		return opErr(err)
	}
	return nil
}
