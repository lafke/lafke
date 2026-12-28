// Package host scans the machine lafke runs on: what is installed, which advisories
// apply to it, and which security settings are risky. It only reads, never uses the
// network, and sends nothing anywhere. Downloading data is package advisory's job.
package host

import (
	"context"
	"slices"
	"time"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/advisory"
	"github.com/lafke/lafke/internal/host/collector"
	"github.com/lafke/lafke/internal/host/exposure"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/matcher"
	"github.com/lafke/lafke/internal/host/posture"
	"github.com/lafke/lafke/internal/host/system"
	"github.com/lafke/lafke/internal/progress"
)

// IncompleteID marks a check that should have run and could not.
const IncompleteID = "host:scan-incomplete"

// Options selects what to scan. With neither part selected, both run.
type Options struct {
	Vulnerabilities   bool
	Misconfigurations bool
	// Runtime relates findings to the processes running now.
	Runtime bool
	Env     system.Env
	Store   advisory.Store
	Now     time.Time
}

// Scan inspects the host and returns its report, including what it could not check.
func Scan(ctx context.Context, o Options) finding.Report {
	report, _ := Inspect(ctx, o)
	return report
}

// Inspect is Scan, also returning what was found installed.
func Inspect(ctx context.Context, o Options) (finding.Report, inventory.Inventory) {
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
		r := matcher.Match(inv, o.Store.LoadPackages, o.Now)
		findings, checks = r.Findings, append(checks, r.Checks...)
		data = append(data, r.Data...)
	}
	var runtime *finding.Runtime
	if o.Runtime {
		progress.Report(ctx, "host: reading running processes")
		var observed inventory.Inventory
		state := exposure.Collect(ctx, o.Env, &observed)
		checks = append(checks, observed.Checks...)
		if o.Env.GOOS == "linux" {
			state.Annotate(findings, inv, collector.PackageFiles(ctx, o.Env), o.Env)
			runtime = state.Summary()
		}
	}
	if o.Misconfigurations {
		progress.Report(ctx, "host: checking security settings")
		r := posture.Check(ctx, o.Env, inv)
		findings, checks = append(findings, r.Findings...), append(checks, r.Checks...)
	}

	report := finding.New("host", append(findings, finding.Gaps("host", checks)...))
	osInfo := inv.OS
	report.Scan = &finding.Scan{
		Runtime: runtime, Status: finding.ScanStatus(checks), Components: len(inv.Components), Checks: checks, Data: data,
		Platform: finding.Platform{OS: osInfo.ID, Name: osInfo.Name, Version: osInfo.Version, Build: osInfo.Build,
			Kernel: osInfo.Kernel, Arch: osInfo.Arch, Container: osInfo.Container},
	}
	return report, inv
}
