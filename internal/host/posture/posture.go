// Package posture checks security settings of a host. A finding needs direct evidence
// of a risky setting; a setting that cannot be read is reported as unchecked. An open
// port or a developer option is not by itself a vulnerability. Nothing is changed.
package posture

import (
	"context"
	"slices"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/system"
)

// Prefix starts the ID of every setting finding, keeping them apart from vulnerabilities.
const Prefix = "host:config:"

// Result is what the settings checks concluded.
type Result struct {
	Findings []finding.Finding
	Checks   []inventory.Check
}

type checker struct {
	env system.Env
	inv inventory.Inventory
	out Result
}

// Check inspects the settings of the operating system in inv.
func Check(ctx context.Context, env system.Env, inv inventory.Inventory) Result {
	c := &checker{env: env, inv: inv}
	switch env.GOOS {
	case "linux":
		c.linux(ctx)
	case "darwin":
		c.darwin(ctx)
	case "windows":
		c.windows(ctx)
	default:
		c.unchecked("settings", "settings are not checked on "+env.GOOS)
	}
	return c.out
}

func (c *checker) report(rule, subject string, severity finding.Severity, title, detail, remedy string) {
	c.out.Findings = append(c.out.Findings, finding.Finding{
		ID: Prefix + rule, Severity: severity, Title: title, Detail: detail,
		Subject: "host:config:" + subject, Remediation: remedy,
	})
}

func (c *checker) done(name string) {
	c.out.Checks = append(c.out.Checks, inventory.Check{Name: "config:" + name, Status: inventory.StatusComplete})
}

func (c *checker) unchecked(name, why string) {
	c.out.Checks = append(c.out.Checks, inventory.Check{Name: "config:" + name, Status: inventory.StatusUnchecked, Detail: why})
}

func (c *checker) installed(name string) bool {
	return slices.ContainsFunc(c.inv.Components, func(x inventory.Component) bool { return x.Name == name })
}
