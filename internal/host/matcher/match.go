// Package matcher decides which advisories apply to installed software. It performs no
// I/O of its own: it reads an inventory and the datasets it is given.
package matcher

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/advisory"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/osv"
)

// policy is what applies to a dataset; a test of what a held one would yield replaces it.
var policy = advisory.Policy

// StaleAfter is the age at which downloaded data is reported as out of date.
const StaleAfter = 7 * 24 * time.Hour

// Loader reads a downloaded dataset, keeping the records of the packages keep accepts,
// or all of them when it is nil.
type Loader func(id string, keep func(pkg string) bool) (advisory.Dataset, error)

// Result is what matching concluded and what it could not.
type Result struct {
	Findings []finding.Finding
	Checks   []inventory.Check
	Data     []finding.DataSource
}

type matcher struct {
	inv      inventory.Inventory
	load     Loader
	now      time.Time
	loaded   map[string]*advisory.Dataset
	indexes  map[string]map[string][]advisory.Record
	out      Result
	unmapped map[string][]string // reason to component names
	rated    map[string]bool     // findings whose severity is the vendor's
}

// Match evaluates the operating system and every component.
func Match(inv inventory.Inventory, load Loader, now time.Time) Result {
	m := &matcher{inv: inv, load: load, now: now, loaded: map[string]*advisory.Dataset{},
		indexes: map[string]map[string][]advisory.Record{}, unmapped: map[string][]string{}, rated: map[string]bool{}}
	m.packages()
	m.tools()
	m.libraries()
	m.platform()
	m.endOfLife()
	m.enrich()
	m.summarize()
	return m.out
}

func (m *matcher) check(name, status, detail string) {
	m.out.Checks = append(m.out.Checks, inventory.Check{Name: name, Status: status, Detail: detail})
}

func (m *matcher) skip(reason, component string) {
	if !slices.Contains(m.unmapped[reason], component) {
		m.unmapped[reason] = append(m.unmapped[reason], component)
	}
}

// dataset loads a source once. A required one that cannot be read fails the scan.
func (m *matcher) dataset(id string, required bool) *advisory.Dataset {
	if d, ok := m.loaded[id]; ok {
		return d
	}
	if p := policy(id); p.Use == advisory.Held {
		m.loaded[id] = nil
		status := inventory.StatusUnchecked
		if required {
			status = inventory.StatusFailed
		}
		m.check("data:"+id, status, "not evaluated: "+p.Reason)
		return nil
	}
	d, err := m.load(id, m.needed(id))
	if err != nil {
		m.loaded[id] = nil
		status, detail := inventory.StatusUnchecked, "not downloaded; run lafke host db update --source "+id
		if advisory.Large(id) {
			detail = "not downloaded; it is large and optional: lafke host db update --source " + id
		}
		if errors.Is(err, advisory.ErrCorrupt) {
			status, detail = inventory.StatusFailed, "damaged; run lafke host db update"
		} else if !errors.Is(err, advisory.ErrMissing) {
			status, detail = inventory.StatusFailed, "cannot be read"
		} else if required {
			status = inventory.StatusFailed
		}
		m.check("data:"+id, status, detail)
		return nil
	}
	m.loaded[id] = &d
	for _, gap := range d.Gaps {
		m.check("data:"+id, inventory.StatusUnchecked, gap)
	}
	p := advisory.Policy(id)
	m.out.Data = append(m.out.Data, finding.DataSource{ID: id, URL: d.URL, FetchedAt: d.FetchedAt.UTC().Format(time.RFC3339), Coverage: d.Window,
		License: p.License, Attribution: p.Attribution})
	if age := m.now.Sub(d.FetchedAt); age > StaleAfter {
		m.out.Findings = append(m.out.Findings, finding.Finding{
			ID: "host:database-stale", Severity: finding.SeverityLow, Title: "Vulnerability data is out of date",
			Detail:      fmt.Sprintf("%s was downloaded %d days ago; newer vulnerabilities are not evaluated", id, int(age.Hours()/24)),
			Subject:     "host:data:" + id,
			Remediation: "Run lafke host db update.",
		})
	}
	return &d
}

// needed names what will be looked up in a dataset: packages in an advisory source,
// CVEs in a score source. It returns nil for a dataset that is read whole.
func (m *matcher) needed(id string) func(string) bool {
	names := map[string]bool{}
	switch {
	case id == advisory.DistroDataset(m.inv.OS):
		for _, c := range m.inv.Components {
			if c.Kind != inventory.KindPackage {
				continue
			}
			names[c.Name], names[c.SourceName()] = true, true
			if c.Ecosystem == "rpm" {
				names[advisory.SourceKey(c.BuildSource)] = true
				names[advisory.ModuleKey(c.Name, moduleStream(c.Upstream()))] = true
			}
		}
	case strings.HasPrefix(id, "osv:"):
		for _, c := range m.inv.Components {
			switch c.Kind {
			case inventory.KindLibrary:
				if advisory.LibraryDataset(c.Ecosystem) == id {
					names[advisory.PackageName(c.Ecosystem, c.Name)] = true
				}
			case inventory.KindTool:
				if source, packages := sources(c); source == id {
					for _, p := range packages {
						names[p] = true
					}
				}
			}
		}
	case id == "epss" || id == "nvd":
		// Scores are read after everything was matched.
		for _, f := range m.out.Findings {
			if f.Advisory != nil {
				for _, cve := range f.Advisory.IDs {
					names[cve] = true
				}
			}
		}
	default:
		return nil
	}
	return func(name string) bool { return names[name] }
}

func (m *matcher) records(id, pkg string) []advisory.Record {
	index, ok := m.indexes[id]
	if !ok {
		// The records are grouped where they are, so the index copies none of them.
		index = map[string][]advisory.Record{}
		all := m.loaded[id].Records
		slices.SortStableFunc(all, func(a, b advisory.Record) int { return strings.Compare(a.Package, b.Package) })
		for i := 0; i < len(all); {
			j := i + 1
			for j < len(all) && all[j].Package == all[i].Package {
				j++
			}
			index[all[i].Package] = all[i:j:j]
			i = j
		}
		m.indexes[id] = index
	}
	return index[pkg]
}

// target is one thing to evaluate against one package of one dataset.
type target struct {
	dataset, pkg, ecosystem string
	version                 string
	name, subject           string
	platform, arch          string
	evidence                string
	paths                   []string
	// remedy says how to move to a fixed version.
	remedy func(fixed string) string
}

// otherStream reports an rpm fix that belongs to another module stream: a modular
// build and a plain one, or two streams of different major versions, do not replace
// each other.
func otherStream(t target, r advisory.Record) bool {
	if t.ecosystem != "rpm" || r.Fixed == "" {
		return false
	}
	modular := func(v string) bool { return strings.Contains(v, ".module") }
	if modular(t.version) != modular(r.Fixed) {
		return true
	}
	major := func(v string) string {
		if _, rest, found := strings.Cut(v, ":"); found {
			v = rest
		}
		m, _, _ := strings.Cut(v, ".")
		return m
	}
	return modular(t.version) && major(t.version) != major(r.Fixed)
}

var minorStream = regexp.MustCompile(`\.el\d+_\d+`)

// streamRepaired names the vulnerabilities an rpm has the fix of its own minor release
// for. Red Hat fixes each of them separately, so a build of el9_7 that carries the
// el9_7 fix is not affected for being older than the el9_8 one.
func streamRepaired(t target, records []advisory.Record) map[string]bool {
	out := map[string]bool{}
	tag := minorStream.FindString(t.version)
	if t.ecosystem != "rpm" || tag == "" {
		return out
	}
	missing := map[string]bool{}
	for _, r := range records {
		if r.Status != advisory.Fixed || minorStream.FindString(r.Fixed) != tag || otherStream(t, r) {
			continue
		}
		// An incomplete fix is followed by another in the same stream.
		if c, ok := Compare(t.ecosystem, t.version, r.Fixed); ok && c >= 0 {
			out[r.ID] = true
		} else {
			missing[r.ID] = true
		}
	}
	for id := range missing {
		delete(out, id)
	}
	return out
}

// applies reports whether the version is inside the record's range.
func applies(t target, r advisory.Record) (affected, ok bool) {
	if otherStream(t, r) {
		return false, true
	}
	if unordered(t.ecosystem, t.version, r.Introduced) || unordered(t.ecosystem, t.version, r.Fixed) ||
		unordered(t.ecosystem, t.version, r.LastAffected) {
		return false, false
	}
	if r.Introduced != "" {
		c, ok := Compare(t.ecosystem, t.version, r.Introduced)
		if !ok {
			return false, false
		}
		if c < 0 {
			return false, true
		}
	}
	if r.LastAffected != "" {
		c, ok := Compare(t.ecosystem, t.version, r.LastAffected)
		if !ok {
			return false, false
		}
		if c > 0 {
			return false, true
		}
	}
	if r.Fixed != "" {
		c, ok := Compare(t.ecosystem, t.version, r.Fixed)
		return c < 0, ok
	}
	return true, true
}

// evaluate reports every vulnerability that applies to a target, once each however many
// records and aliases describe it.
func (m *matcher) evaluate(t target, records []advisory.Record) {
	type vuln struct {
		ids     []string
		records []advisory.Record
	}
	var vulns []*vuln
	byID := map[string]*vuln{}
	unreadable := 0
	// An rpm that has the fix an advisory names is not also open for that CVE.
	repaired := map[string]bool{}
	if t.ecosystem == "rpm" {
		for _, r := range records {
			if r.Fixed != "" && !otherStream(t, r) {
				if affected, ok := applies(t, r); ok && !affected {
					repaired[r.ID] = true
				}
			}
		}
	}
	backported := streamRepaired(t, records)
	var bounded map[string]bool
	if strings.HasPrefix(t.dataset, "osv:") {
		bounded = fixedIDs(records)
	}
	for _, r := range records {
		// An unreviewed record that names no version at all does not outweigh another
		// record of the same vulnerability that names the fixed one.
		if r.Status == advisory.Open && r.Introduced == "" && r.Fixed == "" && r.LastAffected == "" &&
			(bounded[r.ID] || slices.ContainsFunc(r.Aliases, func(id string) bool { return bounded[id] })) {
			continue
		}
		if r.Fixed == "" && repaired[r.ID] || backported[r.ID] {
			continue
		}
		affected, ok := applies(t, r)
		if !ok {
			unreadable++
			continue
		}
		if !affected {
			continue
		}
		ids := append([]string{r.ID}, r.Aliases...)
		var v *vuln
		for _, id := range ids {
			// An advisory for several CVEs is not the same vulnerability as each.
			if found := byID[id]; found != nil && (id == r.ID || !strings.HasPrefix(id, "ALSA-") && !strings.HasPrefix(id, "RLSA-") && !strings.HasPrefix(id, "AVG-")) {
				v = found
				break
			}
		}
		if v == nil {
			v = &vuln{}
			vulns = append(vulns, v)
		}
		v.records = append(v.records, r)
		for _, id := range ids {
			if !slices.Contains(v.ids, id) {
				v.ids = append(v.ids, id)
				byID[id] = v
			}
		}
	}
	if unreadable > 0 {
		m.skip("a version could not be compared", t.name+" "+t.version)
	}
	for _, v := range vulns {
		slices.SortStableFunc(v.ids, func(a, b string) int { return cmp.Compare(idRank(a), idRank(b)) })
		m.report(t, v.ids, v.records)
	}
}

// fixedIDs holds every identifier of the records that name a fixed version.
func fixedIDs(records []advisory.Record) map[string]bool {
	ids := map[string]bool{}
	for _, r := range records {
		if r.Fixed == "" {
			continue
		}
		ids[r.ID] = true
		for _, id := range r.Aliases {
			ids[id] = true
		}
	}
	return ids
}

func idRank(id string) int {
	switch {
	case strings.HasPrefix(id, "CVE-"):
		return 0
	case strings.HasPrefix(id, "GHSA-"):
		return 1
	}
	return 2
}

var severityRank = map[string]int{"negligible": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

var statusRank = map[string]int{advisory.Potential: 1, advisory.Unknown: 2, advisory.Investigating: 3, advisory.Open: 4}

func (m *matcher) report(t target, ids []string, records []advisory.Record) {
	best := records[0]
	adv := &finding.Advisory{
		IDs: ids, Component: t.name, Installed: t.version, Platform: t.platform, Arch: t.arch,
		Evidence: t.evidence, Source: m.loaded[t.dataset].URL, Paths: t.paths,
		UpdatedAt: m.loaded[t.dataset].FetchedAt.UTC().Format(time.RFC3339),
	}
	note := ""
	for _, r := range records {
		// Several applicable ranges: the nearest fix is the one to move to.
		// An undetermined range also has an end, which is not a fix.
		if r.Fixed != "" && r.Status != advisory.Unknown {
			if c, ok := Compare(t.ecosystem, r.Fixed, adv.Fixed); adv.Fixed == "" || ok && c < 0 {
				adv.Fixed, best = r.Fixed, r
			}
		}
		if severityRank[r.Severity] > severityRank[best.Severity] {
			best.Severity = r.Severity
		}
		if r.CVSS > adv.CVSS {
			adv.CVSS, adv.Vector = r.CVSS, r.Vector
		}
		note = cmp.Or(note, r.Note)
	}
	adv.Status = best.Status
	// Among records with no fix, the most certain one decides.
	for _, r := range records {
		if statusRank[r.Status] > statusRank[adv.Status] {
			adv.Status, note = r.Status, cmp.Or(r.Note, note)
		}
	}
	if adv.Fixed != "" {
		adv.Status = advisory.Fixed
	}
	var bounds []string
	if best.Introduced != "" {
		bounds = append(bounds, ">= "+best.Introduced)
	}
	switch {
	case adv.Fixed != "":
		bounds = append(bounds, "< "+adv.Fixed)
	case best.LastAffected != "":
		bounds = append(bounds, "<= "+best.LastAffected)
	}
	adv.Affected = strings.Join(bounds, ", ")

	f := finding.Finding{
		ID: "known-vulnerability:" + ids[0], Title: "Known vulnerability", Subject: t.subject,
		Severity: finding.SeverityMedium, Advisory: adv,
	}
	// The vendor's rating wins; CVSS is used when it gives none.
	rating := best.Severity
	if rating == "" {
		rating = osv.SeverityForScore(adv.CVSS)
	}
	if rating == "negligible" {
		rating = "info"
	}
	if s, err := finding.ParseSeverity(rating); err == nil {
		f.Severity = s
	}
	switch adv.Status {
	case advisory.Fixed:
		f.Detail = fmt.Sprintf("%s affects %s %s; fixed in %s", ids[0], t.name, t.version, adv.Fixed)
		f.Remediation = t.remedy(adv.Fixed)
	case advisory.Unknown:
		f.ID, f.Title, f.Severity = "host:undetermined:"+ids[0], "Vulnerability applicability is undetermined", finding.SeverityInfo
		f.Detail = fmt.Sprintf("the data does not determine whether %s affects %s %s", ids[0], t.name, t.version)
	case advisory.Investigating:
		f.ID, f.Title, f.Severity = "host:under-investigation:"+ids[0], "Vulnerability is under investigation", finding.SeverityInfo
		f.Detail = fmt.Sprintf("the vendor is still investigating whether %s affects %s %s", ids[0], t.name, t.version)
	case advisory.Potential:
		f.ID, f.Title, f.Severity = "host:potential:"+ids[0], "Possibly affected, not confirmed", finding.SeverityInfo
		f.Detail = fmt.Sprintf("%s may affect %s %s", ids[0], t.name, t.version)
	default:
		f.Detail = fmt.Sprintf("%s affects %s %s; the vendor has released no fix", ids[0], t.name, t.version)
		f.Remediation = "No fixed version is available. Remove the software or limit its exposure if the risk matters."
	}
	if note != "" {
		f.Detail += " (" + note + ")"
	}
	m.rated[f.ID+"\x00"+f.Subject] = best.Severity != ""
	m.out.Findings = append(m.out.Findings, f)
}

func platformName(o inventory.OS) string {
	return strings.TrimSpace(o.ID + " " + cmp.Or(o.Codename, o.Version))
}

func (m *matcher) packages() {
	var packages []inventory.Component
	for _, c := range m.inv.Components {
		if c.Kind == inventory.KindPackage && c.Ecosystem != "brew" {
			packages = append(packages, c)
		}
	}
	if len(packages) == 0 {
		return
	}
	id := advisory.DistroDataset(m.inv.OS)
	if id == "" {
		m.check("vulnerabilities:system-packages", inventory.StatusUnchecked, "no advisory source for "+cmp.Or(m.inv.OS.ID, "this system"))
		return
	}
	d := m.dataset(id, true)
	if d == nil {
		return
	}

	// Kernel sources are matched against the running image only: headers and old images
	// share the source name but are not what runs.
	kernels := map[string]bool{"linux": true}
	running := false
	// The release of the running rpm kernel; dnf and zypper keep older ones installed.
	runningRPM := ""
	for _, c := range packages {
		if strings.HasPrefix(c.Name, "linux-image-") {
			kernels[c.SourceName()] = true
			running = running || c.Running
		}
		if c.Ecosystem == "rpm" && c.Running {
			running, runningRPM = true, c.Upstream()
		}
	}
	if !running {
		why := "the running kernel is not an installed package"
		if m.inv.OS.Container {
			why = "a container runs the host's kernel"
		}
		m.check("vulnerabilities:kernel", inventory.StatusUnchecked, why)
	}

	// One source package builds many binaries; report it once.
	type group struct {
		c        inventory.Component
		binaries []string
	}
	var order []string
	groups := map[string]*group{}
	var idle idleSet
	for _, c := range packages {
		if c.Foreign {
			m.skip("installed from a third-party repository", c.Name)
			continue
		}
		// A kernel that is installed and not running is summed up apart: nothing of it
		// runs now, and it would if it were booted.
		if kernels[c.SourceName()] && !c.Running ||
			runningRPM != "" && c.Ecosystem == "rpm" && inventory.KernelImage(c.Name) && c.Upstream() != runningRPM {
			idle.installed = append(idle.installed, c)
			continue
		}
		if c.Running {
			idle.running = append(idle.running, c)
		}
		key := c.SourceName() + "@" + c.Upstream()
		if c.Ecosystem == "deb" && strings.Contains(c.Upstream(), "~bpo") {
			m.skip("a backports build, which the advisories do not follow, so finding nothing does not show it is safe", c.SourceName()+" "+c.Upstream())
		}
		if groups[key] == nil {
			groups[key] = &group{c: c}
			order = append(order, key)
		}
		groups[key].binaries = append(groups[key].binaries, c.Name)
	}
	for _, key := range order {
		g := groups[key]
		c := g.c
		t := target{
			dataset: id, pkg: c.SourceName(), ecosystem: c.Ecosystem, version: c.Upstream(), name: c.SourceName(),
			subject: "host:" + c.Ecosystem + ":" + key, platform: platformName(m.inv.OS), arch: c.Arch,
			evidence: fmt.Sprintf("%s: %s", c.Evidence, strings.Join(g.binaries, ", ")),
		}
		t.remedy = func(fixed string) string {
			if (kernels[c.SourceName()] || c.Ecosystem == "rpm" && inventory.KernelImage(c.Name)) && m.installedKernel(packages, c, fixed) {
				return "A fixed kernel is already installed. Reboot to run it."
			}
			return fmt.Sprintf("Update %s to %s or later with the system package manager.", c.SourceName(), fixed)
		}
		records := m.records(id, c.SourceName())
		if c.Ecosystem == "rpm" {
			if strings.Contains(c.Upstream(), ".module") {
				records = slices.Concat(records, m.records(id, advisory.ModuleKey(c.Name, moduleStream(c.Upstream()))))
			}
			// Which of the installed kernels runs is not known, so only what a newer one
			// fixes is reported.
			if (c.Name == "kernel-core" || c.Name == "kernel-rt-core") && !c.Running {
				records = slices.DeleteFunc(slices.Clone(records), func(r advisory.Record) bool { return r.Fixed == "" })
			}
		}
		m.evaluate(t, records)
	}
	m.buildSources(id, packages)
	m.idleKernels(id, idle)
}

// idleSet holds the kernel packages that are not running, and those that are.
type idleSet struct{ installed, running []inventory.Component }

// idleKernels reports, once for each installed version that is not running, the fixes
// it lacks. What has no fix is the running kernel's to report, and which kernel boots
// next is not determined.
func (m *matcher) idleKernels(id string, idle idleSet) {
	var order []string
	missing := map[string]map[string]bool{}
	named := map[string]inventory.Component{}
	runs := func(c inventory.Component) bool {
		return slices.ContainsFunc(idle.running, func(r inventory.Component) bool {
			return r.SourceName() == c.SourceName() && r.Upstream() == c.Upstream()
		})
	}
	for _, c := range idle.installed {
		// Headers and the metapackage of the running version hold no other kernel.
		if c.Ecosystem == "deb" && !strings.HasPrefix(c.Name, "linux-image-") || runs(c) {
			continue
		}
		name := c.SourceName()
		if c.Ecosystem == "rpm" {
			name = "kernel"
		}
		key := name + "@" + c.Upstream()
		if missing[key] == nil {
			missing[key], named[key] = map[string]bool{}, c
			order = append(order, key)
		}
		t := target{ecosystem: c.Ecosystem, version: c.Upstream()}
		for _, r := range m.records(id, c.SourceName()) {
			if r.Fixed == "" || r.Status != advisory.Fixed {
				continue
			}
			if affected, ok := applies(t, r); ok && affected {
				missing[key][r.ID] = true
			}
		}
	}
	for _, key := range order {
		ids := slices.Sorted(maps.Keys(missing[key]))
		if len(ids) == 0 {
			continue
		}
		c := named[key]
		list := strings.Join(ids[:min(len(ids), 20)], ", ")
		if len(ids) > 20 {
			list += ", ..."
		}
		m.out.Findings = append(m.out.Findings, finding.Finding{
			ID: "host:kernel-not-running", Severity: finding.SeverityLow, Title: "Installed kernel that is not running lacks fixes",
			Detail: fmt.Sprintf("%s %s is installed and not running; it lacks the fixes of %d known vulnerabilities and would be exposed if booted: %s",
				c.Name, c.Upstream(), len(ids), list),
			Subject:     "host:" + c.Ecosystem + ":" + key,
			Remediation: "Remove the old kernel, or keep it from being booted.",
		})
	}
}

// moduleStream is the stream an rpm module build belongs to: the major version.
func moduleStream(version string) string {
	if _, rest, found := strings.Cut(version, ":"); found {
		version = rest
	}
	stream, _, _ := strings.Cut(version, ".")
	return stream
}

// upstreamVersion is the version of an rpm's epoch:version-release.
func upstreamVersion(evr string) string {
	if _, rest, found := strings.Cut(evr, ":"); found {
		evr = rest
	}
	v, _, _ := strings.Cut(evr, "-")
	return v
}

// buildSources evaluates what a publisher lists under an rpm's source package, which
// is where unfixed vulnerabilities are. An advisory for a fix settles the question for
// its CVE: either the binary is older and already reported, or it has the fix.
func (m *matcher) buildSources(id string, packages []inventory.Component) {
	type group struct {
		c        inventory.Component
		binaries []string
		running  bool
	}
	var order []string
	groups := map[string]*group{}
	for _, c := range packages {
		if c.Ecosystem != "rpm" || c.BuildSource == "" || c.Foreign {
			continue
		}
		key := c.BuildSource + "@" + c.Upstream()
		if groups[key] == nil {
			groups[key] = &group{c: c}
			order = append(order, key)
		}
		groups[key].binaries = append(groups[key].binaries, c.Name)
		groups[key].running = groups[key].running || c.Running
	}
	for _, key := range order {
		g := groups[key]
		source, version := g.c.BuildSource, g.c.Upstream()
		// Only a running kernel is evaluated; its headers share the source name.
		if inventory.KernelImage(source) && !g.running {
			continue
		}
		records := m.records(id, advisory.SourceKey(source))
		if len(records) == 0 {
			continue
		}
		// What the vendor says of a binary package, fixed or not, is more specific than
		// what it says of the source.
		settled := map[string]bool{}
		for _, binary := range g.binaries {
			for _, r := range m.records(id, binary) {
				if r.Fixed != "" || r.Status != advisory.Unknown {
					settled[r.ID] = true
				}
			}
		}
		// A source build's fix says nothing of a subpackage that is versioned on its own,
		// so it is read only against the same upstream version.
		records = slices.DeleteFunc(slices.Clone(records), func(r advisory.Record) bool {
			return settled[r.ID] || r.Fixed != "" && upstreamVersion(r.Fixed) != upstreamVersion(version)
		})
		m.evaluate(target{
			dataset: id, pkg: source, ecosystem: "rpm", version: version, name: source, arch: g.c.Arch,
			subject: "host:rpm:" + source + "@" + version, platform: platformName(m.inv.OS),
			evidence: fmt.Sprintf("%s: %s", g.c.Evidence, strings.Join(g.binaries, ", ")),
			remedy: func(fixed string) string {
				return fmt.Sprintf("Update %s to %s or later with the system package manager.", source, fixed)
			},
		}, records)
	}
}

func (m *matcher) installedKernel(packages []inventory.Component, running inventory.Component, fixed string) bool {
	return slices.ContainsFunc(packages, func(c inventory.Component) bool {
		same := c.SourceName() == running.SourceName() && strings.HasPrefix(c.Name, "linux-image-") ||
			c.Ecosystem == "rpm" && c.Name == running.Name && inventory.KernelImage(c.Name)
		if c.Running || !same {
			return false
		}
		order, ok := Compare(c.Ecosystem, c.Upstream(), fixed)
		return ok && order >= 0
	})
}

// sources maps a tool to the dataset and package its upstream advisories are under.
func sources(c inventory.Component) (dataset string, packages []string) {
	switch c.Name {
	case "node":
		return "nodejs", []string{"node"}
	case "go":
		return "go", []string{"stdlib", "toolchain"}
	case "npm", "pnpm", "bun", "deno":
		return "npm-tools", []string{c.Name}
	case "yarn":
		if strings.HasPrefix(c.Version, "1.") || strings.HasPrefix(c.Version, "0.") {
			return "npm-tools", []string{"yarn"}
		}
		return "npm-tools", []string{"@yarnpkg/cli"}
	case "dotnet-runtime", "aspnetcore-runtime":
		return "dotnet", []string{c.Name}
	}
	return "", nil
}

// cveTool matches an upstream install against the records its project publishes. The
// feed is large and optional outside macOS, so without it the tool is unchecked.
func (m *matcher) cveTool(c inventory.Component) {
	if m.dataset(cveData, m.inv.OS.Family == "darwin") == nil {
		m.skip("no advisory source for this upstream install without the cve feed", c.Name+" "+c.Version)
		return
	}
	name := c.Name
	note := ""
	if c.Origin == "homebrew" {
		note = " (Homebrew may carry patches that the version does not show)"
	}
	m.evaluate(target{
		dataset: cveData, ecosystem: upstream[name], version: c.Version, name: name, arch: c.Arch,
		subject: "host:tool:" + name + "@" + c.Version, platform: m.inv.OS.ID,
		evidence: fmt.Sprintf("%s (%s), upstream version%s", c.Evidence, c.Origin, note), paths: c.Paths,
		remedy: func(fixed string) string {
			return fmt.Sprintf("Update %s to %s or later, or remove this installation.", name, fixed)
		},
	}, m.cveRecords(name, c.Version))
}

func (m *matcher) tools() {
	for _, c := range m.inv.Components {
		if c.Kind != inventory.KindTool {
			if c.Ecosystem == "brew" || c.Ecosystem == "windows-app" || c.Ecosystem == "macos-app" {
				m.skip("no advisory source for "+c.Ecosystem+" software", c.Name)
			}
			continue
		}
		// The distribution backports fixes without changing the upstream version, so its
		// packages are judged by its advisories only.
		if strings.HasPrefix(c.Origin, inventory.SystemOrigin) {
			continue
		}
		if upstream[c.Name] != "" {
			m.cveTool(c)
			continue
		}
		id, pkgs := sources(c)
		if id == "" {
			m.skip("no advisory source for this upstream install", c.Name+" "+c.Version)
			continue
		}
		if m.dataset(id, true) == nil {
			continue
		}
		var records []advisory.Record
		for _, p := range pkgs {
			records = append(records, m.records(id, p)...)
		}
		name := c.Name
		m.evaluate(target{
			dataset: id, ecosystem: "tool", version: c.Version, name: name, arch: c.Arch,
			subject: "host:tool:" + name + "@" + c.Version, platform: m.inv.OS.ID,
			evidence: fmt.Sprintf("%s (%s)", c.Evidence, c.Origin), paths: c.Paths,
			remedy: func(fixed string) string {
				return fmt.Sprintf("Update %s to %s or later, or remove this installation.", name, fixed)
			},
		}, records)
		if c.Name == "node" {
			m.nodeRecords(c, records)
		}
	}
}

// nodeRecords adds what Node.js's CVE records name and its advisory index does not yet
// list. The feed is optional, so without it the newest may be missed.
func (m *matcher) nodeRecords(c inventory.Component, indexed []advisory.Record) {
	if m.dataset(cveData, false) == nil {
		// The installs were judged against the index, so what is missing is a data source.
		const lag = "; Node.js's advisory index can lag the CVE records this feed has"
		for i, k := range m.out.Checks {
			if k.Name == "data:"+cveData && !strings.HasSuffix(k.Detail, lag) {
				m.out.Checks[i].Detail += lag
			}
		}
		return
	}
	listed := map[string]bool{}
	for _, r := range indexed {
		listed[r.ID] = true
	}
	var records []advisory.Record
	for _, r := range m.records(cveData, "node") {
		if !listed[r.ID] {
			records = append(records, r)
		}
	}
	m.evaluate(target{
		dataset: cveData, ecosystem: "tool", version: c.Version, name: c.Name, arch: c.Arch,
		subject: "host:tool:" + c.Name + "@" + c.Version, platform: m.inv.OS.ID,
		evidence: fmt.Sprintf("%s (%s)", c.Evidence, c.Origin), paths: c.Paths,
		remedy: func(fixed string) string {
			return fmt.Sprintf("Update %s to %s or later, or remove this installation.", c.Name, fixed)
		},
	}, records)
}

// enrich adds exploitation signals and NVD scores, which change nothing about what applies.
func (m *matcher) enrich() {
	found := slices.ContainsFunc(m.out.Findings, func(f finding.Finding) bool { return f.Advisory != nil })
	if !found {
		return
	}
	kev, epss, nvd := m.dataset("kev", false), m.dataset("epss", false), m.dataset("nvd", false)
	listed := map[string]bool{}
	if kev != nil {
		for _, id := range kev.KEV {
			listed[id] = true
		}
	}
	for i := range m.out.Findings {
		f := &m.out.Findings[i]
		a := f.Advisory
		if a == nil {
			continue
		}
		if kev != nil {
			a.KEV = new(false)
		}
		for _, id := range a.IDs {
			if listed[id] {
				*a.KEV = true
			}
			if epss != nil {
				if score, ok := epss.EPSS[id]; ok && (a.EPSS == nil || score > *a.EPSS) {
					a.EPSS = new(score)
				}
			}
			if nvd != nil && a.CVSS == 0 {
				if s, ok := nvd.Scores[id]; ok {
					a.CVSS, a.Vector = s.CVSS, s.Vector
					// Only an unrated finding takes its severity from NVD.
					if !m.rated[f.ID+"\x00"+f.Subject] {
						if sev, err := finding.ParseSeverity(osv.SeverityForScore(s.CVSS)); err == nil {
							f.Severity = sev
						}
					}
				}
			}
		}
		if a.KEV != nil && *a.KEV {
			f.Detail += "; listed by CISA as exploited in the wild"
		}
	}
}

func (m *matcher) summarize() {
	reasons := make([]string, 0, len(m.unmapped))
	for r := range m.unmapped {
		reasons = append(reasons, r)
	}
	slices.Sort(reasons)
	for _, reason := range reasons {
		names := m.unmapped[reason]
		slices.Sort(names)
		shown := names
		if len(shown) > 20 {
			shown = shown[:20]
		}
		detail := fmt.Sprintf("%s: %d not evaluated: %s", reason, len(names), strings.Join(shown, ", "))
		if len(names) > len(shown) {
			detail += ", ..."
		}
		m.check("vulnerabilities:unmatched", inventory.StatusUnchecked, detail)
	}
}
