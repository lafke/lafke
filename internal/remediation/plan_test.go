package remediation

import (
	"slices"
	"strings"
	"testing"

	"github.com/lafke/lafke/internal/finding"
)

func TestNewPlan(t *testing.T) {
	vuln := func(id, component, installed, fixed string, severity finding.Severity) finding.Finding {
		status := "fixed"
		if fixed == "" {
			status = "open"
		}
		return finding.Finding{ID: "known-vulnerability:" + id, Severity: severity, Subject: "host:deb:" + component + "@" + installed,
			Advisory: &finding.Advisory{IDs: []string{id}, Component: component, Installed: installed, Fixed: fixed, Status: status}}
	}
	accepted := vuln("CVE-9", "quiet", "1", "2", finding.SeverityCritical)
	accepted.Suppressed = &finding.Suppression{Reason: "x", VEX: "v"}
	running := vuln("CVE-4", "daemon", "1.0-1", "1.0-2", finding.SeverityHigh)
	running.Exposure = &finding.Exposure{State: finding.RuntimeRunning, Services: []string{"daemon.service"}}

	plan := NewPlan(finding.New("host", []finding.Finding{
		vuln("CVE-1", "openssl", "3.0.1-1", "3.0.2-1", finding.SeverityHigh),
		vuln("CVE-2", "openssl", "3.0.1-1", "3.0.10-1", finding.SeverityCritical),
		vuln("CVE-3", "openssl", "3.0.1-1", "", finding.SeverityLow),
		vuln("CVE-5", "old", "1", "", finding.SeverityMedium),
		running, accepted,
		{ID: "host:end-of-life", Severity: finding.SeverityHigh, Subject: "host:os:debian@10", Remediation: "Upgrade."},
		{ID: "host:unchecked", Severity: finding.SeverityInfo, Subject: "host:check:kernel", Detail: "not checked"},
	}))

	byComponent := map[string]Action{}
	for _, a := range plan.Actions {
		byComponent[a.Component] = a
	}
	if a := byComponent["openssl"]; a.Kind != "update" || a.Target != "3.0.10-1" || !slices.Equal(a.Remaining, []string{"CVE-3"}) || a.Severity != finding.SeverityCritical {
		t.Errorf("openssl %+v", a)
	}
	if a := byComponent["old"]; a.Kind != "no-fix" || a.Target != "" {
		t.Errorf("old %+v", a)
	}
	if a := byComponent["daemon"]; !strings.Contains(strings.Join(a.Impact, " "), "daemon.service") {
		t.Errorf("daemon %+v", a)
	}
	if byComponent["host:os:debian@10"].Kind != "end-of-support" {
		t.Errorf("%+v", plan.Actions)
	}
	if _, ok := byComponent["quiet"]; ok {
		t.Error("accepted finding planned")
	}
	if len(plan.NotAssessed) != 1 || plan.Actions[0].Component != "daemon" || plan.Actions[1].Component != "openssl" {
		t.Errorf("%+v", plan)
	}
}
