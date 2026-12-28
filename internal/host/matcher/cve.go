package matcher

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/advisory"
	"github.com/lafke/lafke/internal/host/inventory"
)

// cveData is the dataset built from the CVE records vendors publish themselves.
const cveData = "cve"

func majorOf(v string) int {
	major, _, _ := strings.Cut(v, ".")
	n, err := strconv.Atoi(major)
	if err != nil {
		return -1
	}
	return n
}

// macos matches the operating system against Apple's CVE records. A record names the
// first fixed version of each release line Apple patched, so a version is read within
// its own line. A line the record does not name is affected only as far as the record
// says, which is not at all: it is reported as undetermined.
func (m *matcher) macos() {
	o := m.inv.OS
	if o.Version == "" {
		return
	}
	d := m.dataset(cveData, true)
	if d == nil {
		return
	}
	subject := "host:macos:macos@" + o.Version
	major := majorOf(o.Version)

	// The day a major version appeared: its own first release closes every earlier CVE.
	released := ""
	latest := advisory.Release{}
	known := false
	for _, r := range d.Releases {
		if majorOf(r.Version) != major {
			continue
		}
		known = true
		if c, ok := Compare("tool", r.Version, strconv.Itoa(major)); ok && c == 0 && r.Date != "" {
			released = r.Date
		}
		if c, ok := Compare("tool", r.Version, o.Version); ok && c > 0 {
			if c, ok := Compare("tool", r.Version, latest.Version); latest.Version == "" || ok && c > 0 {
				latest = r
			}
		}
	}
	if !known {
		m.check("vulnerabilities:os", inventory.StatusUnchecked, fmt.Sprintf("Apple's CVE records name no fixed release of macOS %d", major))
		return
	}
	if latest.Version != "" {
		m.out.Findings = append(m.out.Findings, finding.Finding{
			ID: "host:security-update-missing", Severity: finding.SeverityHigh, Title: "A security update is not installed",
			Detail:  fmt.Sprintf("macOS %s is installed; Apple has published CVE fixes in %s (%s)", o.Version, latest.Version, latest.Date),
			Subject: subject, Remediation: "Install the update from System Settings, General, Software Update.",
		})
	}

	byID := map[string][]advisory.Record{}
	var ids []string
	for _, r := range m.records(cveData, "macos") {
		if byID[r.ID] == nil {
			ids = append(ids, r.ID)
		}
		byID[r.ID] = append(byID[r.ID], r)
	}
	var apply []advisory.Record
	var undetermined []string
	for _, id := range ids {
		var line []advisory.Record
		highest, published := -1, ""
		for _, r := range byID[id] {
			highest, published = max(highest, majorOf(r.Fixed)), r.Published
			if majorOf(r.Fixed) == major {
				line = append(line, r)
			}
		}
		switch {
		case len(line) > 0:
			for _, r := range line {
				// The same version with a Rapid Security Response cannot be told apart.
				if c, ok := Compare("tool", o.Version, r.Fixed); r.Note != "" && ok && c == 0 {
					undetermined = append(undetermined, id)
					continue
				}
				apply = append(apply, r)
			}
		case highest < major && released != "" && published != "" && published < released:
			// Fixed in an older line before this major version was released.
		default:
			undetermined = append(undetermined, id)
		}
	}
	m.evaluate(target{
		dataset: cveData, ecosystem: "tool", version: o.Version, name: "macos", subject: subject, arch: o.Arch,
		platform: "macos " + o.Version, evidence: "operating system version " + o.Version + " (" + o.Build + ")",
		remedy: func(fixed string) string { return "Update macOS to " + fixed + " or later." },
	}, apply)
	if n := len(undetermined); n > 0 {
		slices.Sort(undetermined)
		m.out.Findings = append(m.out.Findings, finding.Finding{
			ID: "host:undetermined:macos-release-line", Severity: finding.SeverityInfo, Title: "Vulnerability applicability is undetermined",
			Detail: fmt.Sprintf("%d CVEs name fixed versions only for other macOS release lines, so whether macOS %s is affected is unknown: %s",
				n, o.Version, strings.Join(undetermined[max(0, n-10):], ", ")),
			Subject: subject, Remediation: "Upgrade to the newest macOS release, which receives every fix.",
		})
	}
}

// upstream is the version scheme of each upstream project the CVE records describe.
var upstream = map[string]string{"python": "pypi", "openssl": "openssl", "php": "tool", "git": "tool"}

// cveRecords selects the records that decide an upstream install: those of the running
// system, and, where a publisher counts unlisted versions as affected, an undetermined
// record for a release line it does not list.
func (m *matcher) cveRecords(name, version string) []advisory.Record {
	line := func(v string) string {
		parts := strings.Split(v, ".")
		return strings.Join(parts[:min(2, len(parts))], ".")
	}
	var out []advisory.Record
	listed, unlisted := map[string]bool{}, map[string]advisory.Record{}
	var order []string
	for _, r := range m.records(cveData, name) {
		if r.OS != "" && r.OS != m.inv.OS.Family {
			continue
		}
		out = append(out, r)
		if line(r.Introduced) == line(version) || line(r.Fixed) == line(version) || line(r.LastAffected) == line(version) {
			listed[r.ID] = true
		}
		if r.Default {
			if _, ok := unlisted[r.ID]; !ok {
				order = append(order, r.ID)
			}
			unlisted[r.ID] = r
		}
	}
	for _, id := range order {
		if listed[id] {
			continue
		}
		r := unlisted[id]
		// Only a version older than the listed lines can be one the fix skipped.
		if c, ok := Compare(upstream[name], version, r.Fixed); !ok || c < 0 {
			r.Introduced, r.Fixed, r.LastAffected, r.Status = "", "", "", advisory.Unknown
			out = slices.DeleteFunc(out, func(x advisory.Record) bool { return x.ID == id })
			out = append(out, r)
		}
	}
	return out
}
