package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/lafke/lafke/internal/finding"
)

var errUnsupportedReport = errors.New(`unknown command "analyze-report"`)

// Limits are cooperative. An explicit zero allows no work.
type Limits struct {
	TimeoutMS      *uint64 `json:"timeout_ms,omitempty"`
	MaxProjectWork *uint64 `json:"max_project_work,omitempty"`
}

// Analysis keeps the original response separate from findings that callers
// merge and sort. Evidence indices refer to the original order only.
type Analysis struct {
	Discovered *uint64 `json:"discovered_files"`
	Coverage   struct {
		Libraries struct {
			Inputs     map[string]string `json:"inputs"`
			Rejected   uint64            `json:"rejected"`
			OverBudget uint64            `json:"over_budget"`
		} `json:"libraries"`
		Files []struct {
			Path   string
			Status string
		} `json:"files"`
		Imports map[string][]string            `json:"unresolved_imports"`
		Exports map[string]map[string][]string `json:"unresolved_exports"`
		Calls   []struct {
			File                     string
			Line, Column, Candidates uint64
		} `json:"unresolved_calls"`
	} `json:"coverage"`
	Progress struct {
		Work      map[string]uint64 `json:"work"`
		Processed *uint64           `json:"source_files_processed"`
		Stop      *struct {
			Stage  string
			Reason json.RawMessage
		} `json:"stop"`
	} `json:"progress"`
	ParserBytes *uint64           `json:"parser_bytes"`
	Stages      map[string]uint64 `json:"stage_us"`
	Memory      map[string]uint64 `json:"process_memory"`

	Status   string            `json:"status"`
	Findings []finding.Finding `json:"findings"`
	Raw      json.RawMessage   `json:"-"`
}

func (a Analysis) Incomplete() bool {
	return a.Status == "partial" || a.Status == "stopped"
}

// AnalyzeReport falls back only on an explicit rejection of the command.
// A legacy engine cannot enforce requested limits.
func AnalyzeReport(root string, opts Options, limits Limits) (Analysis, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return Analysis{}, err
	}
	req := request{Root: abs, AssumeParams: opts.AssumeParams, Limits: limits}
	var raw json.RawMessage
	err = call("analyze-report", req, opts.Progress, &raw)
	var a Analysis
	if errors.Is(err, errUnsupportedReport) {
		if limits != (Limits{}) {
			return Analysis{}, fmt.Errorf("analysis limits require an engine with analyze-report support")
		}
		a.Status = "legacy"
		a.Findings, err = AnalyzeWith(abs, opts)
	} else if err == nil {
		a, err = decodeReport(raw)
	}
	if err != nil {
		return Analysis{}, err
	}
	if a.Findings == nil {
		return Analysis{}, errors.New("invalid engine response: missing findings")
	}
	for _, f := range a.Findings {
		if f.ID == "" || f.Title == "" || f.Severity.Rank() < 0 {
			return Analysis{}, errors.New("invalid engine response: incomplete finding")
		}
	}
	if a.Status == "legacy" {
		a.Raw, err = json.Marshal(struct {
			Status   string            `json:"status"`
			Findings []finding.Finding `json:"findings"`
		}{a.Status, a.Findings})
		if err != nil {
			return Analysis{}, err
		}
	}
	return a, nil
}

func decodeReport(raw json.RawMessage) (Analysis, error) {
	var r Analysis
	if err := json.Unmarshal(raw, &r); err != nil {
		return Analysis{}, fmt.Errorf("invalid engine response: %w", err)
	}
	switch r.Status {
	case "finished", "partial", "stopped":
	default:
		return Analysis{}, fmt.Errorf("invalid engine response: analysis status %q", r.Status)
	}
	if r.Discovered == nil || r.Coverage.Files == nil || uint64(len(r.Coverage.Files)) != *r.Discovered ||
		r.Progress.Work == nil || r.Progress.Processed == nil || *r.Progress.Processed > *r.Discovered || r.ParserBytes == nil || r.Stages == nil {
		return Analysis{}, errors.New("invalid engine response: incomplete analysis accounting")
	}
	for _, file := range r.Coverage.Files {
		switch file.Status {
		case "analyzed", "incomplete", "skipped", "pending", "visited":
		default:
			return Analysis{}, fmt.Errorf("invalid engine response: file status %q", file.Status)
		}
		if file.Path == "" {
			return Analysis{}, errors.New("invalid engine response: incomplete file coverage")
		}
	}
	stop := r.Progress.Stop
	if (r.Status == "stopped") != (stop != nil) || (stop != nil && (stop.Stage == "" || !validStopReason(stop.Reason))) {
		return Analysis{}, errors.New("invalid engine response: inconsistent analysis stop")
	}
	r.Raw = raw
	return r, nil
}

// Budget stops carry a work kind, while other reasons are strings.
func validStopReason(raw json.RawMessage) bool {
	var reason string
	if json.Unmarshal(raw, &reason) == nil {
		return reason != ""
	}
	var budget struct {
		Kind string `json:"work_budget_exceeded"`
	}
	return json.Unmarshal(raw, &budget) == nil && budget.Kind != ""
}
