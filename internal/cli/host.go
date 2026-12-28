package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/lafke/lafke/internal/exceptions"
	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host"
	"github.com/lafke/lafke/internal/host/advisory"
	"github.com/lafke/lafke/internal/host/collector"
	"github.com/lafke/lafke/internal/host/drift"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/system"
	"github.com/lafke/lafke/internal/policy"
	"github.com/lafke/lafke/internal/prioritization"
	pkgpolicy "github.com/lafke/lafke/pkg/policy"
	"github.com/spf13/cobra"
)

// The inspected machine and the downloader, replaced in tests.
var (
	hostEnv     = system.Local
	hostFetcher = advisory.NewFetcher
)

func hostStore() (advisory.Store, error) {
	dir, err := advisory.DefaultDir()
	if err != nil {
		return advisory.Store{}, fmt.Errorf("locate the host database: %w", err)
	}
	return advisory.Store{Dir: dir}, nil
}

func removeHostData() error {
	store, err := hostStore()
	if err != nil {
		return err
	}
	_, err = store.Remove()
	return err
}

func runHostScan(ctx context.Context, vulnerabilities, misconfigurations, runtime bool) (finding.Report, error) {
	store, err := hostStore()
	if err != nil {
		return finding.Report{}, err
	}
	return host.Scan(ctx, host.Options{Vulnerabilities: vulnerabilities, Misconfigurations: misconfigurations,
		Runtime: runtime, Env: hostEnv(), Store: store, Now: time.Now().UTC()}), nil
}

func newHostCommand(opts *options) *cobra.Command {
	var vulnerabilities, misconfigurations, prioritize, runtime bool
	var newOnly bool
	var failOn, since string
	var statements vexInput
	cmd := &cobra.Command{
		Use:   "host",
		Short: "Scan this machine for vulnerable software and risky settings",
		Long: `Scan the machine lafke runs on: operating system and packages, developer tools
and runtimes, and security settings. Vulnerabilities and risky settings are
separate findings.

The scan only reads. It needs no administrator rights, changes nothing, and uses
no network: advisories come from a local database, which lafke host db update
downloads. Nothing about this machine is sent anywhere.

Parts that are not supported or cannot be read are reported as findings of their
own, never as clean. Exit status is 1 for findings at or above --fail-on and 2
when a check that should have run could not.

Accepted findings are read only from the file named by --exceptions.

--format cyclonedx or spdx writes the installed software as an SBOM. --new-only
with --since reports only findings a snapshot did not have, and the parts that
could not be checked.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			threshold, err := finding.ParseSeverity(failOn)
			if err != nil {
				return opErr(err)
			}
			if _, err := hostNetwork(opts); err != nil {
				return err
			}
			format := strings.ToLower(opts.format)
			if prioritize && format != "text" && format != "" && format != "json" {
				return opErr(fmt.Errorf("--prioritize supports --format text or json"))
			}
			sbomFormat := format == "cyclonedx" || format == "spdx"
			if newOnly != (since != "") {
				return opErr(errors.New("--new-only and --since are used together"))
			}
			if sbomFormat && (newOnly || prioritize || vulnerabilities || misconfigurations) {
				return opErr(fmt.Errorf("--format %s writes every component and vulnerability; it takes no filtering flags", format))
			}
			documents, err := statements.load(opts)
			if err != nil {
				return opErr(err)
			}
			var old drift.Snapshot
			if newOnly {
				if old, err = readSnapshot(since); err != nil {
					return opErr(err)
				}
			}
			var report finding.Report
			var inv inventory.Inventory
			if sbomFormat || len(documents) > 0 {
				report, inv, err = inspectHost(cmd.Context(), runtime)
				if len(documents) > 0 && err == nil && (vulnerabilities || misconfigurations) {
					err = errors.New("--vex cannot be combined with --vulnerabilities or --misconfigurations")
				}
			} else {
				report, err = runHostScan(cmd.Context(), vulnerabilities, misconfigurations, runtime)
			}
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
			report = applyVEX(report, inv, documents)
			// Gaps are judged on the whole scan, before anything is filtered out.
			complete := report
			if newOnly {
				report = drift.Additions(old, report)
			}
			switch {
			case sbomFormat:
				err = writeObservedScan(cmd.OutOrStdout(), report, inv, format, toolVersion(cmd))
			case prioritize:
				err = writePriority(cmd.OutOrStdout(), report, format)
			default:
				err = finding.Write(cmd.OutOrStdout(), report, opts.format)
			}
			if err != nil {
				return opErr(err)
			}
			if err := scanIncompleteErr(complete); err != nil {
				return err
			}
			if !opts.noFail {
				if n := report.AtLeast(threshold); n > 0 {
					return trustErr("findings at or above %s: %d", threshold, n)
				}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&vulnerabilities, "vulnerabilities", false, "check installed software against advisories (both checks run when neither flag is given)")
	cmd.Flags().BoolVar(&misconfigurations, "misconfigurations", false, "check security settings")
	cmd.Flags().BoolVar(&runtime, "runtime", false, "relate findings to running processes and listening ports (Linux)")
	cmd.Flags().BoolVar(&prioritize, "prioritize", false, "order findings by severity and exploitation signals (text or json)")
	cmd.Flags().StringVar(&failOn, "fail-on", "high", "exit 1 when an unaccepted finding meets this severity: critical, high, medium, low, or info")
	statements.flags(cmd)
	cmd.Flags().BoolVar(&newOnly, "new-only", false, "report only findings that are not in the --since snapshot")
	cmd.Flags().StringVar(&since, "since", "", "snapshot written by lafke host snapshot")
	cmd.AddCommand(newHostDBCommand(opts), newHostSnapshotCommand(opts), newHostDiffCommand(opts))
	return cmd
}

func writePriority(w io.Writer, report finding.Report, format string) error {
	ranked := prioritization.Rank(report, prioritization.Context{Version: 1})
	ranked.Limitation = "Scores combine severity, CISA KEV listing and EPSS. They do not show whether the vulnerable code is reachable on this machine."
	if format == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(ranked)
	}
	fmt.Fprintln(w, ranked.Limitation)
	if s := ranked.Scan; s != nil {
		fmt.Fprintf(w, "host scan %s\n", s.Status)
	}
	for _, item := range ranked.Items {
		fmt.Fprintf(w, "%d [%s] %s %s\n", item.Score, item.Finding.Severity, item.Finding.ID, item.Finding.Subject)
	}
	return nil
}

// hostNetwork applies the policy's network mode and the flags that override it.
func hostNetwork(opts *options) (pkgpolicy.Network, error) {
	pol, err := policy.LoadWithProfile(opts.policy, opts.profile)
	if err != nil {
		return pkgpolicy.Network{}, opErr(err)
	}
	return scanOptions(opts, pol)
}

// expandSources replaces the libraries shorthand with every ecosystem's feed.
func expandSources(ids []string) []string {
	var out []string
	for _, id := range ids {
		if id != "libraries" {
			out = append(out, id)
			continue
		}
		for _, ecosystem := range slices.Sorted(maps.Keys(advisory.Libraries)) {
			out = append(out, advisory.LibraryDataset(ecosystem))
		}
	}
	return out
}

func newHostDBCommand(opts *options) *cobra.Command {
	db := &cobra.Command{Use: "db", Short: "Manage the local vulnerability database used by lafke host"}

	var sources []string
	var acceptShrink bool
	update := &cobra.Command{
		Use:   "update",
		Short: "Download the advisories for this machine's operating system",
		Long: `Download public advisory feeds into the local database. Which feeds are asked
for follows from the operating system; the requests carry nothing about installed
software. A feed that fails keeps its previous copy, as does one that lost most
of its entries or is older than the stored copy. --source selects feeds by
name, such as debian:trixie, ubuntu:24.04, msrc, cve, osv:npm or kev.
--source libraries selects every language ecosystem that lafke artifact,
container and rootfs match against.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			net, err := hostNetwork(opts)
			if err != nil {
				return err
			}
			if net.Mode == pkgpolicy.ModeOffline {
				return opErr(errors.New("host db update needs the network and offline mode is set"))
			}
			store, err := hostStore()
			if err != nil {
				return opErr(err)
			}
			out := cmd.OutOrStdout()
			ids := sources
			if len(ids) == 0 {
				for _, id := range advisory.Plan(collector.Platform(hostEnv())) {
					ids = append(ids, id)
				}
				if !slices.Contains(ids, "cve") {
					fmt.Fprintf(out, "%-16s skipped: add --source cve (several hundred MB) to check upstream Python, PHP, OpenSSL and git installs\n", "cve")
				}
			}
			ids = expandSources(ids)
			// A source named with --source is still refused, by the fetcher.
			if len(sources) == 0 {
				ids = slices.DeleteFunc(ids, func(id string) bool {
					p := advisory.Policy(id)
					if p.Use == advisory.Held {
						fmt.Fprintf(out, "%-16s held: %s\n", id, p.Reason)
					}
					return p.Use == advisory.Held
				})
			}
			failed := 0
			fetcher := hostFetcher()
			fetcher.AcceptShrink = acceptShrink
			advisory.Update(cmd.Context(), fetcher, store, ids, func(r advisory.Result) {
				if r.Err != nil {
					failed++
					fmt.Fprintf(out, "%-16s failed: %v\n", r.ID, r.Err)
					return
				}
				note := ""
				if r.Unchanged {
					note = ", unchanged"
				}
				fmt.Fprintf(out, "%-16s %d entries%s\n", r.ID, r.Entries, note)
				if r.ID == "nvd" {
					fmt.Fprintln(out, advisory.Policy(r.ID).Attribution)
				}
			})
			if failed > 0 {
				return opErr(fmt.Errorf("%d of %d feeds failed; their previous copies are unchanged", failed, len(ids)))
			}
			return nil
		},
	}
	update.Flags().StringArrayVar(&sources, "source", nil, "download only this feed (repeatable)")
	update.Flags().BoolVar(&acceptShrink, "accept-shrink", false, "replace a copy even when the new one is much smaller or older")

	status := &cobra.Command{
		Use: "status", Short: "Show which advisories are downloaded and how old they are", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := hostStore()
			if err != nil {
				return opErr(err)
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "database %s\n", store.Dir)
			ids := advisory.Plan(collector.Platform(hostEnv()))
			for _, id := range store.List() {
				if !slices.Contains(ids, id) {
					ids = append(ids, id)
				}
			}
			var notices []string
			for _, id := range ids {
				p := advisory.Policy(id)
				if p.Use == advisory.Held {
					fmt.Fprintf(out, "%-16s held: %s\n", id, p.Reason)
					continue
				}
				d, err := store.Load(id)
				if err == nil && p.Attribution != "" && !slices.Contains(notices, p.Attribution) {
					notices = append(notices, p.Attribution)
				}
				switch {
				case errors.Is(err, advisory.ErrMissing):
					fmt.Fprintf(out, "%-16s not downloaded\n", id)
				case err != nil:
					fmt.Fprintf(out, "%-16s damaged\n", id)
				default:
					fmt.Fprintf(out, "%-16s %s, %d entries, %s, from %s\n", id, d.FetchedAt.Format(time.RFC3339), d.Len(), p.License, d.URL)
				}
				if g, ok := store.Previous(id); ok {
					fmt.Fprintf(out, "%-16s previous copy: %s, %d entries\n", "", g.FetchedAt.Format(time.RFC3339), g.Entries)
				}
			}
			for _, n := range notices {
				fmt.Fprintln(out, n)
			}
			return nil
		},
	}

	clear := &cobra.Command{
		Use: "clear", Short: "Delete the downloaded advisories", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := hostStore()
			if err != nil {
				return opErr(err)
			}
			n, err := store.Remove()
			if err != nil {
				return opErr(err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "removed %d datasets\n", n)
			return nil
		},
	}

	rollback := &cobra.Command{
		Use: "rollback <source>", Short: "Restore the copy the last update replaced", Args: cobra.ExactArgs(1),
		Long: `Swap the stored copy of one feed with the one the last update replaced, without
using the network. Running it again swaps them back. The next host db update reads
the source again.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := hostStore()
			if err != nil {
				return opErr(err)
			}
			g, err := store.Rollback(args[0])
			if err != nil {
				return opErr(fmt.Errorf("roll back %s: %w", args[0], err))
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%-16s %s, %d entries\n", args[0], g.FetchedAt.Format(time.RFC3339), g.Entries)
			return nil
		},
	}

	db.AddCommand(update, status, rollback, clear)
	return db
}
