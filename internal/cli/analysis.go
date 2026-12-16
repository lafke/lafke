package cli

import (
	"fmt"
	"os"

	"github.com/lafke/lafke/internal/engine"
	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/progress"
	"github.com/spf13/cobra"
)

type sourceOptions struct {
	output             string
	timeoutMS, maxWork uint64
}

func (s *sourceOptions) bind(cmd *cobra.Command) {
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
	return engine.AnalyzeReport(path, engine.Options{AssumeParams: assumeParams, Progress: func(stage string) { progress.Report(cmd.Context(), stage) }}, limits)
}

func (s sourceOptions) write(cmd *cobra.Command, opts *options, report finding.Report, a engine.Analysis) error {
	if err := finding.Write(cmd.OutOrStdout(), report, opts.format); err != nil {
		return err
	}
	if s.output != "" {
		raw := a.Raw
		if err := os.WriteFile(s.output, append(raw, '\n'), 0600); err != nil {
			return err
		}
	}
	if a.Status == "stopped" {
		return fmt.Errorf("source analysis stopped before completion")
	}
	return nil
}
