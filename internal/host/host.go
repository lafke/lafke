// Package host scans the machine lafke runs on: what is installed, which advisories
// apply to it, and which security settings are risky. It only reads, never uses the
// network, and sends nothing anywhere. Downloading data is package advisory's job.
package host

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/advisory"
	"github.com/lafke/lafke/internal/host/collector"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/matcher"
	"github.com/lafke/lafke/internal/host/posture"
	"github.com/lafke/lafke/internal/host/system"
	"github.com/lafke/lafke/internal/progress"
)

const (
	// IncompleteID marks a check that should have run and could not.
	IncompleteID = "host:scan-incomplete"
	uncheckedID  = "host:unchecked"
)

// Options selects what to scan. With neither part selected, both run.
type Options struct {
	Vulnerabilities   bool
	Misconfigurations bool
	Env               system.Env
	Store             advisory.Store
	Now               time.Time
}

// Scan inspects the host and returns its report, including what it could not check.
func Scan(ctx context.Context, o Options) finding.Report {
	if !o.Vulnerabilities && !o.Misconfigurations {
		o.Vulnerabilities, o.Misconfigurations = true, true
	}
	progress.Report(ctx, "host: reading installed software")
	inv := collector.Collect(ctx, o.Env)
	if o.Vulnerabilities {
		progress.Report(ctx, "host: finding developer tools")
		collector.Tools(ctx, o.Env, &inv)
	}
	inv.Normalize()

	var findings []finding.Finding
	checks := slices.Clone(inv.Checks)
	data := []finding.DataSource{}
	if o.Vulnerabilities {
		progress.Report(ctx, "host: matching advisories")
		r := matcher.Match(inv, o.Store.Load, o.Now)
		findings, checks = r.Findings, append(checks, r.Checks...)
		data = append(data, r.Data...)
	}
	if o.Misconfigurations {
		progress.Report(ctx, "host: checking security settings")
		r := posture.Check(ctx, o.Env, inv)
		findings, checks = append(findings, r.Findings...), append(checks, r.Checks...)
	}

	status := inventory.StatusComplete
	for _, c := range checks {
		if c.Status == inventory.StatusFailed {
			status = inventory.StatusFailed
			break
		}
		if c.Status == inventory.StatusUnchecked {
			status = "partial"
		}
	}
	report := finding.New("host", append(findings, gaps(checks)...))
	osInfo := inv.OS
	report.Scan = &finding.Scan{
		Status: status, Components: len(inv.Components), Checks: checks, Data: data,
		Platform: finding.Platform{OS: osInfo.ID, Name: osInfo.Name, Version: osInfo.Version, Build: osInfo.Build,
			Kernel: osInfo.Kernel, Arch: osInfo.Arch, Container: osInfo.Container},
	}
	return report
}

// gaps turns checks that did not complete into findings, so every output format shows
// them and none can read as a clean result.
func gaps(checks []finding.Check) []finding.Finding {
	details := map[string][]string{}
	failed := map[string]bool{}
	var names []string
	for _, c := range checks {
		if c.Status == inventory.StatusComplete {
			continue
		}
		if details[c.Name] == nil {
			names = append(names, c.Name)
		}
		details[c.Name] = append(details[c.Name], c.Detail)
		failed[c.Name] = failed[c.Name] || c.Status == inventory.StatusFailed
	}
	var out []finding.Finding
	for _, name := range names {
		f := finding.Finding{ID: uncheckedID, Severity: finding.SeverityInfo, Title: "Not checked",
			Subject: "host:check:" + name, Detail: strings.Join(details[name], "; ")}
		if failed[name] {
			f.ID, f.Severity, f.Title = IncompleteID, finding.SeverityHigh, "A host check could not complete"
			f.Remediation = "Fix the cause and scan again. Until then the result for this part is unknown, not clean."
		}
		out = append(out, f)
	}
	return out
}
