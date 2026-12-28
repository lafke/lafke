// Package drift compares two inspections of a host. Something that is missing from
// the newer one is called fixed or removed only when the newer one was able to look:
// otherwise it is unverified.
package drift

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/inventory"
)

// Version of the snapshot format.
const Version = 1

const maxSnapshot = 256 << 20

// Component is one installed item as recorded in a snapshot.
type Component struct {
	Kind      string `json:"kind"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Name      string `json:"name"`
	Source    string `json:"source,omitempty"`
	Version   string `json:"version,omitempty"`
	Arch      string `json:"arch,omitempty"`
	Origin    string `json:"origin,omitempty"`
	PURL      string `json:"purl,omitempty"`
}

// Snapshot is one inspection, kept for later comparison.
type Snapshot struct {
	Version    int            `json:"version"`
	TakenAt    string         `json:"takenAt"`
	Components []Component    `json:"components"`
	Report     finding.Report `json:"report"`
}

// New records an inspection.
func New(inv inventory.Inventory, report finding.Report, at time.Time) Snapshot {
	s := Snapshot{Version: Version, TakenAt: at.UTC().Format(time.RFC3339), Report: report, Components: []Component{}}
	for _, c := range inv.Components {
		s.Components = append(s.Components, Component{Kind: c.Kind, Ecosystem: c.Ecosystem, Name: c.Name,
			Source: c.SourceName(), Version: c.Version, Arch: c.Arch, Origin: c.Origin, PURL: inventory.PURL(c, inv.OS)})
	}
	return s
}

// Read parses a snapshot file.
func Read(r io.Reader) (Snapshot, error) {
	var s Snapshot
	raw, err := io.ReadAll(io.LimitReader(r, maxSnapshot+1))
	if err != nil {
		return s, err
	}
	if len(raw) > maxSnapshot {
		return s, errors.New("snapshot is too large")
	}
	if json.Unmarshal(raw, &s) != nil || s.Version != Version || s.Report.Tool != "host" || s.Report.Scan == nil {
		return s, errors.New("not a snapshot written by lafke host snapshot")
	}
	return s, nil
}

// Change states of something that is no longer reported.
const (
	// Fixed: the component changed version and the finding is gone.
	Fixed = "fixed"
	// Removed: the component is no longer installed.
	Removed = "removed"
	// Withdrawn: the same version is installed and the advisory no longer applies.
	Withdrawn = "advisory-changed"
	// Resolved: a setting that was reported is no longer risky.
	Resolved = "resolved"
	// Unverified: the newer scan could not check it, so nothing is concluded.
	Unverified = "unverified"
)

// Gone is a finding of the older snapshot that the newer scan does not report.
type Gone struct {
	State   string          `json:"state"`
	Reason  string          `json:"reason,omitempty"`
	Finding finding.Finding `json:"finding"`
}

// Appeared is a finding the older snapshot did not have.
type Appeared struct {
	// Cause is installed, updated, advisory (the data changed), setting or checked
	// (the older scan could not look).
	Cause   string          `json:"cause"`
	Finding finding.Finding `json:"finding"`
}

// PackageChange is software that was added, removed or changed version.
type PackageChange struct {
	Name      string   `json:"name"`
	Ecosystem string   `json:"ecosystem,omitempty"`
	Before    []string `json:"before,omitempty"`
	After     []string `json:"after,omitempty"`
}

// Diff is what changed between two snapshots.
type Diff struct {
	From      string          `json:"from"`
	To        string          `json:"to"`
	New       []Appeared      `json:"new"`
	Gone      []Gone          `json:"gone"`
	Packages  []PackageChange `json:"packages"`
	Listeners struct {
		Added   []finding.Listener `json:"added"`
		Removed []finding.Listener `json:"removed"`
	} `json:"listeners"`
	// Coverage lists changes in what could be examined and in the data used.
	Coverage []string `json:"coverage"`
}

// key identifies a finding across versions of the software it is about.
func key(f finding.Finding) string {
	if a := f.Advisory; a != nil && len(a.IDs) > 0 {
		return "advisory " + a.IDs[0] + " " + a.Component + " " + a.Platform
	}
	return f.ID + " " + f.Subject
}

// gap findings describe the scan itself and are reported as coverage instead.
func gap(f finding.Finding) bool {
	return strings.HasSuffix(f.ID, ":unchecked") || strings.HasSuffix(f.ID, ":scan-incomplete")
}

// inventoryCheck names the check that lists an ecosystem's software.
var inventoryCheck = map[string]string{
	"deb": "dpkg", "rpm": "rpm", "apk": "apk", "alpm": "pacman", "tool": "developer-tools",
	"brew": "homebrew", "macos-app": "applications", "windows-app": "installed-software", "windows-update": "windows-updates",
}

func status(s Snapshot) map[string]string {
	out := map[string]string{}
	worse := map[string]int{finding.CheckComplete: 0, finding.CheckUnchecked: 1, finding.CheckFailed: 2}
	for _, c := range s.Report.Scan.Checks {
		if old, ok := out[c.Name]; !ok || worse[c.Status] > worse[old] {
			out[c.Name] = c.Status
		}
	}
	return out
}

func byName(s Snapshot) map[string][]Component {
	out := map[string][]Component{}
	for _, c := range s.Components {
		out[c.Name] = append(out[c.Name], c)
		if c.Source != "" && c.Source != c.Name {
			out[c.Source] = append(out[c.Source], c)
		}
	}
	return out
}

// Compare reports what changed from old to current.
func Compare(old, current Snapshot) Diff {
	d := Diff{From: old.TakenAt, To: current.TakenAt, New: []Appeared{}, Gone: []Gone{}, Packages: []PackageChange{}, Coverage: []string{}}
	d.Listeners.Added, d.Listeners.Removed = []finding.Listener{}, []finding.Listener{}
	before, after := status(old), status(current)
	oldNames, newNames := byName(old), byName(current)

	oldData, currentData := map[string]string{}, map[string]string{}
	hadData, newData := map[string]bool{}, map[string]bool{}
	for _, s := range old.Report.Scan.Data {
		oldData[s.URL], hadData[s.ID] = s.ID, true
	}
	for _, s := range current.Report.Scan.Data {
		currentData[s.URL], newData[s.ID] = s.ID, true
	}
	listed := map[string]bool{}
	for _, c := range current.Components {
		listed[c.Ecosystem] = true
	}

	oldKeys, newKeys := map[string]bool{}, map[string]bool{}
	for _, f := range old.Report.Findings {
		oldKeys[key(f)] = true
	}
	for _, f := range current.Report.Findings {
		newKeys[key(f)] = true
	}

	for _, f := range current.Report.Findings {
		if gap(f) || oldKeys[key(f)] {
			continue
		}
		cause := "setting"
		if a := f.Advisory; a != nil {
			previous := oldNames[a.Component]
			dataset := currentData[a.Source]
			switch {
			case len(previous) == 0:
				cause = "installed"
			case !slices.ContainsFunc(previous, func(c Component) bool { return c.Version == a.Installed }):
				cause = "updated"
			case dataset != "" && !hadData[dataset]:
				cause = "checked"
			default:
				cause = "advisory"
			}
		}
		d.New = append(d.New, Appeared{cause, f})
	}

	// Settings can only be called resolved if everything looked at before still is.
	blind := ""
	for name, was := range before {
		if strings.HasPrefix(name, "config:") && was == finding.CheckComplete && after[name] != finding.CheckComplete {
			blind = name
		}
	}
	for _, f := range old.Report.Findings {
		if gap(f) || newKeys[key(f)] {
			continue
		}
		g := Gone{Finding: f}
		a := f.Advisory
		if a == nil {
			g.State = Resolved
			if blind != "" {
				g.State, g.Reason = Unverified, blind+" was not checked this time"
			}
			d.Gone = append(d.Gone, g)
			continue
		}
		var ecosystem string
		if c := oldNames[a.Component]; len(c) > 0 {
			ecosystem = c[0].Ecosystem
		}
		check := inventoryCheck[ecosystem]
		dataset := oldData[a.Source]
		now := newNames[a.Component]
		switch {
		case check != "" && after[check] != finding.CheckComplete:
			g.State, g.Reason = Unverified, "the installed software could not be listed completely ("+check+")"
		case check == "" && ecosystem != "" && !listed[ecosystem]:
			g.State, g.Reason = Unverified, "nothing shows that this software could be listed this time"
		case dataset != "" && !newData[dataset]:
			g.State, g.Reason = Unverified, "the advisory data "+dataset+" was not available"
		case len(now) == 0:
			g.State = Removed
		case !slices.ContainsFunc(now, func(c Component) bool { return c.Version == a.Installed }):
			g.State = Fixed
		default:
			g.State, g.Reason = Withdrawn, "the same version is installed"
		}
		d.Gone = append(d.Gone, g)
	}

	d.Packages = packages(old, current, after)

	switch oldRun, newRun := old.Report.Scan.Runtime, current.Report.Scan.Runtime; {
	case oldRun != nil && newRun != nil:
		// The port and bind address identify a service; its process may be renamed.
		same := func(a finding.Listener) func(finding.Listener) bool {
			return func(b finding.Listener) bool {
				return a.Protocol == b.Protocol && a.Address == b.Address && a.Port == b.Port
			}
		}
		for _, l := range newRun.Listeners {
			if !slices.ContainsFunc(oldRun.Listeners, same(l)) {
				d.Listeners.Added = append(d.Listeners.Added, l)
			}
		}
		for _, l := range oldRun.Listeners {
			if !slices.ContainsFunc(newRun.Listeners, same(l)) {
				d.Listeners.Removed = append(d.Listeners.Removed, l)
			}
		}
	case oldRun != nil || newRun != nil:
		d.Coverage = append(d.Coverage, "only one snapshot inspected running processes, so listeners are not compared")
	}

	names := map[string]bool{}
	for n := range before {
		names[n] = true
	}
	for n := range after {
		names[n] = true
	}
	for n := range names {
		was, is := before[n], after[n]
		if was == is || was == finding.CheckComplete && is == "" && strings.HasPrefix(n, "data:") {
			continue
		}
		if was == "" {
			was = "absent"
		}
		if is == "" {
			is = "absent"
		}
		d.Coverage = append(d.Coverage, fmt.Sprintf("check %s: %s, was %s", n, is, was))
	}
	for _, id := range oldData {
		if !newData[id] {
			d.Coverage = append(d.Coverage, "data "+id+" is no longer used or not available")
		}
	}
	for id := range newData {
		if !slices.ContainsFunc(old.Report.Scan.Data, func(s finding.DataSource) bool { return s.ID == id }) {
			d.Coverage = append(d.Coverage, "data "+id+" was not used before")
		}
	}
	slices.Sort(d.Coverage)
	return d
}

func packages(old, current Snapshot, after map[string]string) []PackageChange {
	type id struct{ ecosystem, name string }
	versions := func(s Snapshot) map[id][]string {
		out := map[id][]string{}
		for _, c := range s.Components {
			k := id{c.Ecosystem, c.Name}
			if !slices.Contains(out[k], c.Version) {
				out[k] = append(out[k], c.Version)
			}
		}
		for k := range out {
			slices.Sort(out[k])
		}
		return out
	}
	was, is := versions(old), versions(current)
	out := []PackageChange{}
	for k, v := range was {
		// A list that could not be read says nothing about what was removed.
		if check := inventoryCheck[k.ecosystem]; is[k] == nil && check != "" && after[check] != finding.CheckComplete {
			continue
		}
		if !slices.Equal(v, is[k]) {
			out = append(out, PackageChange{Name: k.name, Ecosystem: k.ecosystem, Before: v, After: is[k]})
		}
	}
	for k, v := range is {
		if was[k] == nil {
			out = append(out, PackageChange{Name: k.name, Ecosystem: k.ecosystem, After: v})
		}
	}
	slices.SortFunc(out, func(a, b PackageChange) int { return strings.Compare(a.Name+a.Ecosystem, b.Name+b.Ecosystem) })
	return out
}

// Additions is the report of what is new since old: new findings, and the gaps of
// the current scan, which must never be hidden by a comparison.
func Additions(old Snapshot, current finding.Report) finding.Report {
	seen := map[string]finding.Severity{}
	for _, f := range old.Report.Findings {
		if f.Suppressed == nil {
			seen[key(f)] = f.Severity
		}
	}
	out := current
	out.Findings = []finding.Finding{}
	for _, f := range current.Findings {
		// A finding that got more severe is new again.
		if was, ok := seen[key(f)]; ok && !gap(f) && f.Severity.Rank() <= was.Rank() {
			continue
		}
		out.Findings = append(out.Findings, f)
	}
	return out
}

// WriteText prints a diff.
func WriteText(w io.Writer, d Diff) {
	fmt.Fprintf(w, "changes from %s to %s\n", d.From, d.To)
	fmt.Fprintf(w, "%d new findings, %d no longer reported, %d software changes, %d new listeners\n",
		len(d.New), len(d.Gone), len(d.Packages), len(d.Listeners.Added))
	subject := func(f finding.Finding) string { return f.ID + "  " + f.Subject }
	for _, a := range d.New {
		fmt.Fprintf(w, "new (%s) [%s] %s\n", a.Cause, a.Finding.Severity, subject(a.Finding))
	}
	for _, g := range d.Gone {
		fmt.Fprintf(w, "%s %s", g.State, subject(g.Finding))
		if g.Reason != "" {
			fmt.Fprintf(w, "  (%s)", g.Reason)
		}
		fmt.Fprintln(w)
	}
	for _, p := range d.Packages {
		switch {
		case p.Before == nil:
			fmt.Fprintf(w, "installed %s %s\n", p.Name, strings.Join(p.After, ", "))
		case p.After == nil:
			fmt.Fprintf(w, "uninstalled %s %s\n", p.Name, strings.Join(p.Before, ", "))
		default:
			fmt.Fprintf(w, "changed %s %s -> %s\n", p.Name, strings.Join(p.Before, ", "), strings.Join(p.After, ", "))
		}
	}
	for _, l := range d.Listeners.Added {
		fmt.Fprintf(w, "listening %s %s:%d (%s) %s\n", l.Protocol, l.Address, l.Port, l.Scope, l.Process)
	}
	for _, l := range d.Listeners.Removed {
		fmt.Fprintf(w, "no longer listening %s %s:%d\n", l.Protocol, l.Address, l.Port)
	}
	for _, c := range d.Coverage {
		fmt.Fprintln(w, "coverage: "+c)
	}
}
