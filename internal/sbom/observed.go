package sbom

import (
	"io"
	"slices"
	"strings"
)

// Observed is a component seen on a system or in a built file. Unlike a lockfile
// entry it carries no trust evidence, and nothing about it is inferred.
type Observed struct {
	// Type is a CycloneDX component type, such as library or operating-system.
	Type    string
	Name    string
	Version string
	PURL    string
	License string
	SHA256  string
	// Properties are written under the lafke: prefix.
	Properties [][2]string
}

// ObservedVulnerability ties an advisory to the components it was matched to.
type ObservedVulnerability struct {
	ID       string
	Severity string
	// PURLs or names of the affected components, as given in Observed.
	Affects []Observed
}

// Snapshot is what one inspection saw.
type Snapshot struct {
	Components      []Observed
	Vulnerabilities []ObservedVulnerability
	// Properties describe the inspection, such as what it could not check.
	Properties [][2]string
}

func observedID(c Observed) string {
	sum := contentID(c.Type, c.Name, c.Version, c.PURL)
	id := c.PURL
	if id == "" {
		id = c.Type + ":" + c.Name + "@" + c.Version
	}
	return id + "#" + uuid(sum)[:8]
}

func observedComponents(s Snapshot) []component {
	out := make([]component, 0, len(s.Components))
	seen := map[string]bool{}
	for _, c := range s.Components {
		id := observedID(c)
		if seen[id] {
			continue
		}
		seen[id] = true
		cc := component{ID: id, Type: c.Type, Name: c.Name, Version: c.Version, PURL: c.PURL, License: c.License}
		if c.SHA256 != "" {
			cc.Hashes = []hash{{Alg: "sha256", Hex: c.SHA256}}
		}
		for _, p := range c.Properties {
			cc.Properties = append(cc.Properties, property{PropertyPrefix + p[0], p[1]})
		}
		out = append(out, cc)
	}
	slices.SortFunc(out, func(a, b component) int { return strings.Compare(a.ID, b.ID) })
	return out
}

func observedProperties(s Snapshot) []property {
	var out []property
	for _, p := range s.Properties {
		out = append(out, property{PropertyPrefix + p[0], p[1]})
	}
	return out
}

// WriteObserved writes a snapshot as CycloneDX or SPDX. SPDX has no place here for
// vulnerabilities or inspection properties beyond document annotations, so only the
// components and annotations are written.
func WriteObserved(w io.Writer, spec string, s Snapshot, opts Options) error {
	comps := observedComponents(s)
	if spec == "spdx" {
		return writeSPDX(w, comps, observedProperties(s), "", opts)
	}
	var vulns []cdxVuln
	for _, v := range s.Vulnerabilities {
		out := cdxVuln{ID: v.ID, Source: cdxVulnSrc{Name: "OSV", URL: "https://osv.dev/vulnerability/" + v.ID}}
		if strings.HasPrefix(v.ID, "CVE-") {
			out.Source = cdxVulnSrc{Name: "CVE", URL: "https://www.cve.org/CVERecord?id=" + v.ID}
		}
		if v.Severity != "" {
			out.Ratings = []cdxRating{{Source: out.Source, Severity: v.Severity}}
		}
		for _, a := range v.Affects {
			out.Affects = append(out.Affects, cdxAffects{Ref: observedID(a)})
		}
		vulns = append(vulns, out)
	}
	return writeCycloneDX(w, comps, vulns, observedProperties(s), "", opts)
}
