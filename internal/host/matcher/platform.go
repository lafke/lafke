package matcher

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/advisory"
	"github.com/lafke/lafke/internal/host/inventory"
)

// platform matches the operating system itself on macOS and Windows. A Linux system is
// its packages.
func (m *matcher) platform() {
	switch m.inv.OS.Family {
	case "darwin":
		m.macos()
	case "windows":
		m.windows()
	}
}

func (m *matcher) macos() {
	o := m.inv.OS
	if o.Version == "" {
		return
	}
	d := m.dataset("apple", true)
	if d == nil {
		return
	}
	subject := "host:macos:macos@" + o.Version
	major, _, _ := strings.Cut(o.Version, ".")
	latest := advisory.Release{}
	known := false
	for _, r := range d.Releases {
		rm, _, _ := strings.Cut(r.Version, ".")
		if rm != major {
			continue
		}
		known = true
		if c, ok := Compare("tool", r.Version, o.Version); ok && c > 0 {
			if c, ok := Compare("tool", r.Version, latest.Version); latest.Version == "" || ok && c > 0 {
				latest = r
			}
		}
	}
	if !known {
		m.check("vulnerabilities:os", inventory.StatusUnchecked, "Apple's recent security releases do not cover macOS "+major)
		return
	}
	if latest.Version != "" {
		m.out.Findings = append(m.out.Findings, finding.Finding{
			ID: "host:security-update-missing", Severity: finding.SeverityHigh, Title: "A security update is not installed",
			Detail:  fmt.Sprintf("macOS %s is installed; Apple released %s on %s", o.Version, latest.Version, latest.Date),
			Subject: subject, Remediation: "Install the update from System Settings, General, Software Update.",
		})
	}
	m.evaluate(target{
		dataset: "apple", ecosystem: "tool", version: o.Version, name: "macos", subject: subject, arch: o.Arch,
		platform: "macos " + o.Version, evidence: "operating system version " + o.Version + " (" + o.Build + ")",
		remedy: func(fixed string) string { return "Update macOS to " + fixed + " or later." },
	}, m.records("apple", "macos"))
}

// WindowsProduct is the name Microsoft's security documents give this system, or "".
func WindowsProduct(o inventory.OS) string {
	parts := strings.Split(o.Build, ".")
	if len(parts) < 3 {
		return ""
	}
	build, err := strconv.Atoi(parts[2])
	if err != nil {
		return ""
	}
	arch := map[string]string{"amd64": "x64-based", "arm64": "arm64-based", "386": "32-bit"}[o.Arch]
	if strings.HasPrefix(o.Variant, "Server") {
		name := map[int]string{14393: "2016", 17763: "2019", 20348: "2022", 26100: "2025"}[build]
		if name == "" {
			return ""
		}
		name = "windows server " + name
		if o.Variant == "Server Core" {
			name += " (server core installation)"
		}
		return name
	}
	release := strings.ToLower(o.Version)
	if release == "" || arch == "" {
		return ""
	}
	generation := "10"
	if build >= 22000 {
		generation = "11"
	}
	return "windows " + generation + " version " + release + " for " + arch + " systems"
}

func (m *matcher) windows() {
	o := m.inv.OS
	d := m.dataset("msrc", true)
	if d == nil {
		return
	}
	product := WindowsProduct(o)
	records := m.records("msrc", product)
	if product == "" || len(records) == 0 {
		m.check("vulnerabilities:os", inventory.StatusUnchecked, "Microsoft's data lists no updates for this Windows edition and build")
		return
	}
	installed := strings.Split(o.Build, ".")
	if len(installed) != 4 {
		m.check("vulnerabilities:os", inventory.StatusFailed, "the update revision of this build is unknown, so installed updates cannot be told apart")
		return
	}
	// Updates are cumulative: a fix is present when the revision has reached the first
	// build that carried it, whichever KB delivered it. Hotpatch and regular updates
	// name different revisions, so the lowest one counts.
	line := strings.Join(installed[:3], ".") + "."
	first := map[string]advisory.Record{}
	var ids []string
	for _, r := range records {
		if !strings.HasPrefix(r.Fixed, line) {
			continue
		}
		old, seen := first[r.ID]
		if !seen {
			ids = append(ids, r.ID)
		}
		if c, ok := Compare("tool", r.Fixed, old.Fixed); !seen || ok && c < 0 {
			first[r.ID] = r
		}
	}
	lines := make([]advisory.Record, 0, len(ids))
	for _, id := range ids {
		lines = append(lines, first[id])
	}
	m.evaluate(target{
		dataset: "msrc", ecosystem: "tool", version: o.Build, name: product, arch: o.Arch,
		subject: "host:windows:" + product + "@" + o.Build, platform: product, evidence: "registry build and update revision",
		remedy: func(fixed string) string {
			return "Install the latest cumulative update (build " + fixed + " or later) from Windows Update."
		},
	}, lines)
}

// endOfLife reports software whose maker no longer fixes it.
func (m *matcher) endOfLife() {
	d := m.dataset("eol", false)
	report := func(cycles []advisory.Cycle, product, cycle, name, subject string, severity finding.Severity) {
		for _, c := range cycles {
			if c.Cycle != cycle || c.EOL == "" || c.EOL > m.now.Format("2006-01-02") {
				continue
			}
			detail := fmt.Sprintf("%s %s has reached its end of support", name, cycle)
			if c.EOL > "1970-01-01" {
				detail += " on " + c.EOL
			}
			m.out.Findings = append(m.out.Findings, finding.Finding{
				ID: "host:end-of-life", Severity: severity, Title: "Software is past its end of support",
				Detail: detail, Subject: subject, Remediation: "Upgrade to a supported release.",
			})
		}
	}
	major := func(v string, n int) string {
		parts := strings.Split(v, ".")
		return strings.Join(parts[:min(n, len(parts))], ".")
	}
	if d != nil {
		o := m.inv.OS
		products := map[string]struct {
			name  string
			parts int
		}{"debian": {"debian", 1}, "ubuntu": {"ubuntu", 2}, "alpine": {"alpine", 2}, "almalinux": {"almalinux", 1}, "rocky": {"rocky-linux", 1}, "macos": {"macos", 1}}
		if p, ok := products[o.ID]; ok && o.Version != "" {
			cycle := major(o.Version, p.parts)
			report(d.Cycles[p.name], p.name, cycle, o.ID, "host:os:"+o.ID+"@"+cycle, finding.SeverityHigh)
		}
	}
	runtimes := map[string]struct {
		product string
		parts   int
	}{"node": {"nodejs", 1}, "python": {"python", 2}, "go": {"go", 2}, "ruby": {"ruby", 2}, "php": {"php", 2}}
	seen := map[string]bool{}
	for _, c := range m.inv.Components {
		if c.Kind != inventory.KindTool || strings.HasPrefix(c.Origin, inventory.SystemOrigin) {
			continue
		}
		subject := "host:tool:" + c.Name + "@" + c.Version
		if seen[subject] {
			continue
		}
		seen[subject] = true
		if p, ok := runtimes[c.Name]; ok && d != nil {
			report(d.Cycles[p.product], p.product, major(c.Version, p.parts), c.Name, subject, finding.SeverityMedium)
		}
		if c.Name == "dotnet-runtime" {
			if net := m.dataset("dotnet", true); net != nil {
				report(net.Cycles["dotnet"], "dotnet", major(c.Version, 2), ".NET", subject, finding.SeverityMedium)
			}
		}
	}
}
