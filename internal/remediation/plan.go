package remediation

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/matcher"
	"github.com/lafke/lafke/internal/prioritization"
)

// Action is one thing somebody could do about the findings of a scan. Nothing
// here is carried out.
type Action struct {
	// Kind is update, no-fix, end-of-support, setting or other.
	Kind      string           `json:"kind"`
	Component string           `json:"component,omitempty"`
	Installed string           `json:"installed,omitempty"`
	Platform  string           `json:"platform,omitempty"`
	Severity  finding.Severity `json:"severity"`
	// Priority orders actions: severity, known exploitation and what was running.
	Priority int `json:"priority"`
	// Target is the lowest version that contains every known fix.
	Target string `json:"target,omitempty"`
	// Fixes and Remaining are the vulnerabilities the update does and does not remove.
	Fixes     []string `json:"fixes,omitempty"`
	Remaining []string `json:"remaining,omitempty"`
	Steps     []string `json:"steps"`
	Impact    []string `json:"impact,omitempty"`
}

// Plan is the ordered actions for a report.
type Plan struct {
	Version int      `json:"version"`
	Actions []Action `json:"actions"`
	// NotAssessed lists what the scan could not check, so the plan cannot cover it.
	NotAssessed []string `json:"notAssessed"`
}

// ecosystem tells how the versions of a finding's software are ordered.
func ecosystem(subject string) string {
	if rest, ok := strings.CutPrefix(subject, "pkg:"); ok {
		kind, _, _ := strings.Cut(rest, "/")
		return kind
	}
	parts := strings.SplitN(subject, ":", 3)
	if len(parts) < 3 || parts[0] != "host" {
		return ""
	}
	if parts[1] == "tool" && strings.HasPrefix(parts[2], "openssl@") {
		return "openssl"
	}
	return parts[1]
}

// NewPlan turns the unaccepted findings of a scan report into actions.
func NewPlan(report finding.Report) Plan {
	plan := Plan{Version: 1, Actions: []Action{}, NotAssessed: []string{}}
	ranked := prioritization.Rank(report, prioritization.Context{Version: 1})
	type group struct {
		action Action
		fixed  []string
		eco    string
		open   bool
		run    *finding.Exposure
		asked  bool
	}
	groups := map[string]*group{}
	var order []string
	for _, item := range ranked.Items {
		f := item.Finding
		switch {
		case strings.HasSuffix(f.ID, ":unchecked") || strings.HasSuffix(f.ID, ":scan-incomplete"):
			plan.NotAssessed = append(plan.NotAssessed, strings.TrimSpace(f.Subject+" "+f.Detail))
			continue
		case f.Suppressed != nil:
			continue
		}
		a := f.Advisory
		if a == nil {
			action := Action{Kind: "other", Component: f.Subject, Severity: f.Severity, Priority: item.Score, Steps: []string{cmp.Or(f.Remediation, f.Title)}}
			switch {
			case strings.HasSuffix(f.ID, ":end-of-life"):
				action.Kind = "end-of-support"
				action.Impact = []string{"A new major release can change interfaces and configuration; test before moving."}
			case strings.Contains(f.ID, ":config"):
				action.Kind = "setting"
				action.Impact = []string{"Check what depends on the current setting before changing it."}
			}
			plan.Actions = append(plan.Actions, action)
			continue
		}
		key := a.Component + "\x00" + a.Installed + "\x00" + a.Platform
		g := groups[key]
		if g == nil {
			g = &group{action: Action{Component: a.Component, Installed: a.Installed, Platform: a.Platform, Severity: f.Severity}, eco: ecosystem(f.Subject)}
			groups[key] = g
			order = append(order, key)
		}
		g.action.Priority = max(g.action.Priority, item.Score)
		if f.Severity.Rank() > g.action.Severity.Rank() {
			g.action.Severity = f.Severity
		}
		id := a.IDs[0]
		if a.Fixed == "" {
			g.action.Remaining = append(g.action.Remaining, id)
			g.open = g.open || a.Status == "open"
		} else {
			g.action.Fixes = append(g.action.Fixes, id)
			g.fixed = append(g.fixed, a.Fixed)
		}
		if e := f.Exposure; e != nil {
			g.asked = true
			if g.run == nil || e.State == finding.RuntimeRunning {
				g.run = e
			}
		}
	}

	for _, key := range order {
		g := groups[key]
		a := g.action
		slices.Sort(a.Fixes)
		slices.Sort(a.Remaining)
		slices.Sort(g.fixed)
		g.fixed = slices.Compact(g.fixed)
		if len(g.fixed) == 0 {
			a.Kind = "no-fix"
			reason := "No fixed version is recorded; whether one exists is unknown."
			if g.open {
				reason = "The advisory source lists no fix yet."
			}
			a.Steps = []string{reason,
				"Remove the software if nothing needs it.",
				"Otherwise limit who can reach it, and check the advisory for a mitigation.",
				"Scan again after updating the advisory database."}
		} else {
			a.Kind = "update"
			target, comparable := g.fixed[0], true
			for _, v := range g.fixed[1:] {
				n, ok := matcher.Compare(g.eco, v, target)
				comparable = comparable && ok
				if n > 0 {
					target = v
				}
			}
			if comparable {
				a.Target = target
				a.Steps = []string{fmt.Sprintf("Update %s from %s to %s or later.", a.Component, a.Installed, target)}
				if major(target) != major(a.Installed) {
					a.Impact = append(a.Impact, "The major version changes; review compatibility before updating.")
				}
			} else {
				a.Steps = []string{fmt.Sprintf("Update %s to a version that includes: %s. Their order could not be determined.", a.Component, strings.Join(g.fixed, ", "))}
			}
			if len(a.Remaining) > 0 {
				a.Steps = append(a.Steps, fmt.Sprintf("Vulnerabilities with no recorded fix, which remain after the update: %d.", len(a.Remaining)))
			}
		}
		switch e := g.run; {
		case a.Component == "linux" || strings.HasPrefix(a.Component, "linux-image") || a.Component == "kernel":
			a.Impact = append(a.Impact, "A kernel update takes effect after a reboot.")
		case !g.asked:
			a.Impact = append(a.Impact, "Whether a restart is needed was not checked (lafke host --runtime).")
		case e.RestartPending:
			a.Impact = append(a.Impact, "A process still runs a replaced file; restart it now.")
		case e.State == finding.RuntimeRunning:
			used := strings.Join(append(slices.Clone(e.Services), e.Processes...), ", ")
			if a.Kind == "update" {
				a.Impact = append(a.Impact, "Restart after updating: "+used)
			} else {
				a.Impact = append(a.Impact, "In use by: "+used)
			}
		default:
			a.Impact = append(a.Impact, "No process was seen using it; that does not show it is unused.")
		}
		a.Impact = append(a.Impact, "Effects on software that depends on it were not analyzed.")
		plan.Actions = append(plan.Actions, a)
	}
	slices.SortStableFunc(plan.Actions, func(a, b Action) int {
		// At the same priority, what can be done now comes first.
		return cmp.Or(cmp.Compare(b.Priority, a.Priority), cmp.Compare(rank(a), rank(b)), strings.Compare(a.Component, b.Component))
	})
	return plan
}

// major is the first number of a version, without a distribution epoch.
func major(v string) string {
	if _, rest, ok := strings.Cut(v, ":"); ok {
		v = rest
	}
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexFunc(v, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
		return v[:i]
	}
	return v
}

// WriteText prints a plan.
func (p Plan) WriteText(w io.Writer) {
	fmt.Fprintf(w, "%d actions, highest priority first. Nothing was changed.\n", len(p.Actions))
	for _, a := range p.Actions {
		fmt.Fprintf(w, "\n[%s] %s %s %s\n", a.Severity, a.Kind, a.Component, a.Installed)
		for _, s := range a.Steps {
			fmt.Fprintf(w, "  %s\n", s)
		}
		if len(a.Fixes) > 0 {
			fmt.Fprintf(w, "  fixes: %s\n", strings.Join(a.Fixes, ", "))
		}
		if len(a.Remaining) > 0 {
			fmt.Fprintf(w, "  remaining: %s\n", strings.Join(a.Remaining, ", "))
		}
		for _, s := range a.Impact {
			fmt.Fprintf(w, "  impact: %s\n", s)
		}
	}
	if len(p.NotAssessed) > 0 {
		fmt.Fprintf(w, "\n%d parts were not assessed and are not covered by this plan:\n", len(p.NotAssessed))
		for _, s := range p.NotAssessed {
			fmt.Fprintf(w, "  %s\n", s)
		}
	}
}

// rank puts updates before the actions that have no fix.
func rank(a Action) int {
	if a.Kind == "no-fix" {
		return 1
	}
	return 0
}
