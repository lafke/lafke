package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
)

func Write(w io.Writer, r Report, format string) error {
	switch strings.ToLower(format) {
	case "json":
		return WriteJSON(w, r)
	case "sarif":
		return WriteSARIF(w, r)
	case "junit":
		return WriteJUnit(w, r)
	case "markdown", "md":
		return WriteMarkdown(w, r)
	case "text", "":
		WriteText(w, r)
		return nil
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

func WriteJSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func WriteText(w io.Writer, r Report) {
	counts := r.Count()
	suppressed := r.Suppressed()
	fmt.Fprintf(w, "%d findings", len(r.Findings)-suppressed)
	var parts []string
	for _, sev := range slices.Backward(order) {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, sev))
		}
	}
	if suppressed > 0 {
		parts = append(parts, fmt.Sprintf("%d suppressed", suppressed))
	}
	if len(parts) > 0 {
		fmt.Fprintf(w, " (%s)", strings.Join(parts, ", "))
	}
	fmt.Fprintln(w)
	if s := r.Scan; s != nil {
		about := s.describe()
		if about != "" {
			about += ", "
		}
		fmt.Fprintf(w, "%s scan %s: %s%d components\n", r.Tool, s.Status, about, s.Components)
		for _, f := range s.Files {
			fmt.Fprintf(w, "  file %s: %s\n", f.Path, f.describe())
		}
		for _, d := range s.Data {
			fmt.Fprintf(w, "  data %s, downloaded %s\n", d.ID, d.FetchedAt)
		}
		if rt := s.Runtime; rt != nil {
			fmt.Fprintf(w, "  runtime: %d processes read, %d not readable\n", rt.Processes, rt.Unreadable)
			for _, l := range rt.Listeners {
				fmt.Fprintf(w, "  listening %s\n", l.describe())
			}
		}
	}

	for _, f := range r.Findings {
		tag := string(f.Severity)
		if f.Suppressed != nil {
			tag += ", suppressed"
		}
		fmt.Fprintf(w, "\n[%s] %s  %s\n", tag, f.ID, f.Title)
		if f.Subject != "" {
			fmt.Fprintf(w, "  subject  %s\n", f.Subject)
		}
		if l := f.Location; l != nil {
			fmt.Fprintf(w, "  at       %s:%d\n", l.File, l.Line)
		}
		for _, s := range f.Trace {
			fmt.Fprintf(w, "    %s:%d  %s\n", s.File, s.Line, s.Message)
		}
		if f.Detail != "" {
			fmt.Fprintf(w, "  detail   %s\n", f.Detail)
		}
		if f.Remediation != "" {
			fmt.Fprintf(w, "  fix      %s\n", f.Remediation)
		}
		if e := f.Exposure; e != nil {
			fmt.Fprintf(w, "  runtime  %s\n", e.describe())
		}
		if a := f.Advisory; a != nil {
			if risk := a.risk(); risk != "" {
				fmt.Fprintf(w, "  risk     %s\n", risk)
			}
			fmt.Fprintf(w, "  source   %s (%s)\n", a.Source, a.UpdatedAt)
		}
		if v := f.VEX; v != nil && f.Suppressed == nil {
			fmt.Fprintf(w, "  vex      %s by %q (%s)", v.Status, v.Author, v.Document)
			if v.Note != "" {
				fmt.Fprintf(w, ", %s", v.Note)
			}
			fmt.Fprintln(w)
		}
		if s := f.Suppressed; s != nil {
			fmt.Fprintf(w, "  accepted %s: %s", s.basis(), s.Reason)
			if s.Approver != "" {
				fmt.Fprintf(w, " (%s)", s.Approver)
			}
			fmt.Fprintln(w)
		}
	}
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
	// Invocations and Properties carry a host scan's completeness.
	Invocations []sarifInvocation `json:"invocations,omitempty"`
	Properties  *sarifRunScan     `json:"properties,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool `json:"executionSuccessful"`
}

type sarifRunScan struct {
	Scan *Scan `json:"scan"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string        `json:"id"`
	ShortDescription     sarifMessage  `json:"shortDescription"`
	Help                 *sarifMessage `json:"help,omitempty"`
	DefaultConfiguration sarifConfig   `json:"defaultConfiguration"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          sarifProperties   `json:"properties"`
	// Suppressions marks accepted findings so code scanning shows them as dismissed.
	Suppressions []sarifSuppression `json:"suppressions,omitempty"`
	CodeFlows    []sarifCodeFlow    `json:"codeFlows,omitempty"`
}

type sarifCodeFlow struct {
	ThreadFlows []sarifThreadFlow `json:"threadFlows"`
}

type sarifThreadFlow struct {
	Locations []sarifThreadFlowLocation `json:"locations"`
}

type sarifThreadFlowLocation struct {
	Location sarifLocation `json:"location"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status"`
	Justification string `json:"justification"`
}

type sarifProperties struct {
	Severity    Severity  `json:"severity"`
	Subject     string    `json:"subject,omitempty"`
	Remediation string    `json:"remediation,omitempty"`
	Advisory    *Advisory `json:"advisory,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	Message          *sarifMessage          `json:"message,omitempty"`
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifLogicalLocation struct {
	Name string `json:"name"`
}

// WriteSARIF writes the report as SARIF 2.1.0 so GitHub code scanning can ingest it.
// Findings are about packages, not source lines: each result points at the report's
// source file (when known) and names the package as a logical location.
func WriteSARIF(w io.Writer, r Report) error {
	driver := sarifDriver{
		Name:           "lafke " + r.Tool,
		InformationURI: "https://github.com/lafke/lafke",
		Rules:          []sarifRule{},
	}
	results := make([]sarifResult, 0, len(r.Findings))
	seen := map[string]bool{}
	for _, f := range r.Findings {
		ruleID := ruleID(f)
		if !seen[ruleID] {
			seen[ruleID] = true
			rule := sarifRule{
				ID:                   ruleID,
				ShortDescription:     sarifMessage{Text: f.Title},
				DefaultConfiguration: sarifConfig{Level: sarifLevel(f.Severity)},
			}
			if f.Remediation != "" {
				rule.Help = &sarifMessage{Text: f.Remediation}
			}
			driver.Rules = append(driver.Rules, rule)
		}
		text := f.Title
		if f.Detail != "" {
			text += ": " + f.Detail
		}
		res := sarifResult{
			RuleID:              ruleID,
			Level:               sarifLevel(f.Severity),
			Message:             sarifMessage{Text: text},
			PartialFingerprints: map[string]string{"lafke/v1": fingerprint(f)},
			Properties:          sarifProperties{Severity: f.Severity, Subject: f.Subject, Remediation: f.Remediation, Advisory: f.Advisory},
		}
		if f.Location != nil {
			res.Locations = []sarifLocation{sourceLocation(f.Location.File, f.Location.Line, f.Location.Column, "")}
			if len(f.Trace) > 0 {
				flow := sarifThreadFlow{}
				for _, s := range f.Trace {
					flow.Locations = append(flow.Locations, sarifThreadFlowLocation{Location: sourceLocation(s.File, s.Line, s.Column, s.Message)})
				}
				res.CodeFlows = []sarifCodeFlow{{ThreadFlows: []sarifThreadFlow{flow}}}
			}
		} else if loc, ok := sarifLocationOf(r.Location, f.Subject); ok {
			res.Locations = []sarifLocation{loc}
		}
		if s := f.Suppressed; s != nil {
			why := s.Reason + " (accepted " + s.basis()
			if s.Approver != "" {
				why += " by " + s.Approver
			}
			res.Suppressions = []sarifSuppression{{Kind: "external", Status: "accepted", Justification: why + ")"}}
		}
		results = append(results, res)
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{{Tool: sarifTool{Driver: driver}, Results: results}},
	}
	if r.Scan != nil {
		log.Runs[0].Invocations = []sarifInvocation{{ExecutionSuccessful: r.Scan.Status != "failed"}}
		log.Runs[0].Properties = &sarifRunScan{Scan: r.Scan}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

func sourceLocation(file string, line, col int, msg string) sarifLocation {
	loc := sarifLocation{PhysicalLocation: &sarifPhysicalLocation{
		ArtifactLocation: sarifArtifactLocation{URI: filepath.ToSlash(file)},
		Region:           &sarifRegion{StartLine: line, StartColumn: col},
	}}
	if msg != "" {
		loc.Message = &sarifMessage{Text: msg}
	}
	return loc
}

func sarifLocationOf(file, subject string) (sarifLocation, bool) {
	var loc sarifLocation
	if file != "" {
		loc.PhysicalLocation = &sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: filepath.ToSlash(file)}}
	}
	if subject != "" {
		loc.LogicalLocations = []sarifLogicalLocation{{Name: subject}}
	}
	return loc, loc.PhysicalLocation != nil || len(loc.LogicalLocations) > 0
}

// fingerprint is stable across runs so code scanning can track the same finding over time.
func fingerprint(f Finding) string {
	key := f.ID + "\x00" + f.Subject
	if f.DependencyProject != "" {
		key += "\x00" + f.DependencyProject
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:16])
}

// instanceRules carry a per-finding suffix, such as an advisory ID, that is not part of the rule.
var instanceRules = []string{"known-vulnerability", "malicious-package"}

// ruleID groups findings by kind: "known-vulnerability:GHSA-x" maps to "known-vulnerability",
// while "capability:network" stays distinct because the suffix names the rule itself.
func ruleID(f Finding) string {
	kind, _, _ := strings.Cut(f.ID, ":")
	if slices.Contains(instanceRules, kind) {
		return kind
	}
	return f.ID
}

func sarifLevel(s Severity) string {
	switch s {
	case SeverityCritical, SeverityHigh:
		return "error"
	case SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}
