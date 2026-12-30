package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/lafke/lafke/internal/engine"
	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/progress"
	"github.com/spf13/cobra"
)

type sourceOptions struct {
	output, sarif      string
	timeoutMS, maxWork uint64
}

func (s *sourceOptions) bind(cmd *cobra.Command) {
	cmd.Flags().StringVar(&s.sarif, "sarif-output", "", "also write the combined findings as SARIF 2.1.0")
	cmd.Flags().StringVar(&s.output, "analysis-output", "", "write source analysis details as JSON before imports and exceptions")
	cmd.Flags().Uint64Var(&s.timeoutMS, "analysis-timeout-ms", 0, "cooperative source analysis deadline in milliseconds (unlimited if omitted)")
	cmd.Flags().Uint64Var(&s.maxWork, "max-project-work", 0, "source analysis project work budget (unlimited if omitted)")
}

func (s sourceOptions) analyze(cmd *cobra.Command, path string, assumeParams bool) (engine.Analysis, error) {
	var limits engine.Limits
	if cmd.Flags().Changed("analysis-timeout-ms") {
		limits.TimeoutMS = &s.timeoutMS
	}
	if cmd.Flags().Changed("max-project-work") {
		limits.MaxProjectWork = &s.maxWork
	}
	a, err := engine.AnalyzeReport(path, engine.Options{AssumeParams: assumeParams, Progress: func(stage string) { progress.Report(cmd.Context(), stage) }}, limits)
	if err != nil && s.output != "" {
		writeErr := os.WriteFile(s.output, []byte(`{"status":"failed","outcome":"failed"}`+"\n"), 0600)
		return a, errors.Join(err, writeErr)
	}
	if err == nil {
		describeCredentials(cmd.Context(), path, a.Findings)
	}
	return a, err
}

func (s sourceOptions) write(cmd *cobra.Command, opts *options, report finding.Report, a engine.Analysis) error {
	if err := finding.Write(cmd.OutOrStdout(), report, opts.format); err != nil {
		return err
	}
	if s.sarif != "" {
		if err := writeSourceSARIF(s.sarif, report); err != nil {
			return err
		}
	}
	if s.output != "" {
		if err := writeAnalysis(s.output, a); err != nil {
			return err
		}
	}
	libraries := a.Coverage.Libraries
	var gaps []string
	add := func(n uint64, label string) {
		if n > 0 {
			gaps = append(gaps, fmt.Sprintf("%d %s", n, label))
		}
	}
	add(libraries.Rejected, "rejected")
	add(libraries.OverBudget, "over budget")
	counts := map[string]uint64{}
	for _, status := range libraries.Inputs {
		counts[status]++
	}
	add(counts["unreadable"], "unreadable")
	add(counts["partial"], "partially parsed")
	add(counts["failed"], "failed")
	add(counts["interrupted"], "interrupted")
	add(counts["pending"], "pending")
	if len(gaps) > 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: third-party inputs: %s. See --analysis-output for coverage details.\n", strings.Join(gaps, ", "))
	}
	if a.Status == "stopped" {
		return fmt.Errorf("source analysis stopped before completion")
	}
	if a.Status == "partial" {
		count := 0
		for _, file := range a.Coverage.Files {
			if file.Status == "incomplete" {
				count++
			}
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: partial source analysis (%d incomplete file entries). See --analysis-output for coverage details.\n", count)
	}
	return nil
}

// The Action checks for a completed artifact even when the scan exits 1 or 2.
func writeSourceSARIF(path string, report finding.Report) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".lafke-sarif-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	writeErr := finding.WriteSARIF(f, report)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

// Keep engine status and stop details intact. A marker can make even a
// legacy run known incomplete, but its absence cannot prove completion.
func analysisOutcome(a engine.Analysis) string {
	if a.Status == "stopped" {
		var reason string
		if a.Progress.Stop != nil {
			_ = json.Unmarshal(a.Progress.Stop.Reason, &reason)
		}
		switch reason {
		case "deadline_exceeded":
			return "timeout"
		case "cancelled":
			return "cancelled"
		}
		return "incomplete"
	}
	for _, f := range a.Findings {
		if f.ID == "sast:analysis-incomplete" || f.ID == "sast:secrets-unchecked" {
			return "incomplete"
		}
	}
	switch a.Status {
	case "finished":
		return "complete"
	case "partial":
		return "partial"
	}
	return "unknown"
}

func writeAnalysis(path string, a engine.Analysis) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(a.Raw, &fields); err != nil {
		return err
	}
	outcome, err := json.Marshal(analysisOutcome(a))
	if err != nil {
		return err
	}
	fields["outcome"] = outcome
	raw, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0600)
}
