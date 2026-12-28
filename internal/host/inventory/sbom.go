package inventory

import (
	"strings"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/sbom"
)

// Snapshot describes an inventory and the findings about it for an SBOM. It states
// what was observed: no dependency relationship or identifier is guessed, and what
// could not be checked is carried in the document's properties.
func Snapshot(i Inventory, r finding.Report) sbom.Snapshot {
	var out sbom.Snapshot
	if i.OS.ID != "" {
		out.Components = append(out.Components, sbom.Observed{Type: "operating-system", Name: i.OS.ID, Version: i.OS.Version})
	}
	byPURL := map[string]sbom.Observed{}
	byName := map[string][]sbom.Observed{}
	for _, c := range i.Components {
		if c.Kind == KindUpdate {
			continue
		}
		o := sbom.Observed{Type: "library", Name: c.Name, Version: c.Version, PURL: PURL(c, i.OS), License: c.License, SHA256: c.SHA256}
		if c.Kind == KindTool || c.Kind == KindApplication {
			o.Type = "application"
		}
		add := func(name, value string) {
			if value != "" {
				o.Properties = append(o.Properties, [2]string{name, value})
			}
		}
		add("kind", c.Kind)
		add("ecosystem", c.Ecosystem)
		add("origin", c.Origin)
		if c.Source != c.Name {
			add("source.package", c.Source)
		}
		add("evidence", c.Evidence)
		add("paths", strings.Join(c.Paths, "\n"))
		out.Components = append(out.Components, o)
		if o.PURL != "" {
			byPURL[o.PURL] = o
		}
		byName[c.Name+"@"+c.Version] = append(byName[c.Name+"@"+c.Version], o)
	}

	index := map[string]int{}
	for _, f := range r.Findings {
		a := f.Advisory
		// An accepted finding stays in the document: an SBOM is not where to hide it.
		if a == nil || len(a.IDs) == 0 {
			continue
		}
		var affects []sbom.Observed
		if o, ok := byPURL[f.Subject]; ok {
			affects = []sbom.Observed{o}
		} else {
			affects = byName[a.Component+"@"+a.Installed]
		}
		if len(affects) == 0 {
			continue
		}
		n, ok := index[a.IDs[0]]
		if !ok {
			n = len(out.Vulnerabilities)
			index[a.IDs[0]] = n
			out.Vulnerabilities = append(out.Vulnerabilities, sbom.ObservedVulnerability{ID: a.IDs[0], Severity: string(f.Severity)})
		}
		out.Vulnerabilities[n].Affects = append(out.Vulnerabilities[n].Affects, affects...)
	}

	if s := r.Scan; s != nil {
		out.Properties = append(out.Properties, [2]string{"scan.status", s.Status})
		for _, c := range s.Checks {
			if c.Status != finding.CheckComplete {
				out.Properties = append(out.Properties, [2]string{"scan." + c.Status, c.Name + ": " + c.Detail})
			}
		}
		for _, d := range s.Data {
			out.Properties = append(out.Properties, [2]string{"data", d.ID + " " + d.FetchedAt})
		}
		for _, file := range s.Files {
			out.Components = append(out.Components, sbom.Observed{Type: "file", Name: file.Path, SHA256: file.SHA256,
				Properties: [][2]string{{"kind", file.Kind}}})
		}
	}
	return out
}
