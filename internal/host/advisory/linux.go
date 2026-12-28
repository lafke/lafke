package advisory

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/lafke/lafke/internal/osv"
)

const (
	alpineURL = "https://secdb.alpinelinux.org/"
	osvBucket = "https://osv-vulnerabilities.storage.googleapis.com/"
	// ubuntuExport holds every release and is about 1 GB.
	ubuntuExport     = osvBucket + "Ubuntu/all.zip"
	maxUbuntuArchive = 4 << 30
)

// debianReleases maps a codename to the version OSV names the release by.
var debianReleases = map[string]string{
	"stretch": "9", "buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14", "duke": "15",
}

// retiredDebian are the releases OSV no longer tracks vulnerability by vulnerability.
var retiredDebian = map[string]bool{"stretch": true, "buster": true, "bullseye": true}

// debian reads OSV's conversion of the Debian security data for one release, by source
// package, including what has no fix.
func (f *Fetcher) debian(ctx context.Context, d *Dataset, codename string) error {
	version, ok := debianReleases[codename]
	if !ok {
		return fmt.Errorf("no advisory data for the Debian release %q", codename)
	}
	if retiredDebian[codename] {
		return f.debianArchive(ctx, d, codename, version)
	}
	ecosystem := "Debian:" + version
	d.URL = osvBucket + "Debian/all.zip"
	d.Window = "Debian entries without a CVE are not included, and ones Debian has not yet determined read as open"
	return zipped(ctx, f, d.URL, func(name string) bool { return strings.HasPrefix(name, "DEBIAN-CVE-") }, naming(ecosystem, parseRanged), func(r osvRecord) error {
		if r.Withdrawn != "" {
			return nil
		}
		id := strings.TrimPrefix(r.ID, "DEBIAN-")
		score, vector := r.cvss()
		for _, a := range r.Affected {
			if a.Package.Ecosystem != ecosystem {
				continue
			}
			rec := Record{Package: a.Package.Name, ID: id, Status: Open, CVSS: score, Vector: vector}
			for _, rg := range a.Ranges {
				for _, e := range rg.Events {
					if e.Fixed != "" {
						rec.Status, rec.Fixed = Fixed, e.Fixed
					}
				}
			}
			switch urgency := a.EcosystemSpecific.Urgency; urgency {
			case "high", "medium", "low":
				rec.Severity = urgency
			case "unimportant":
				rec.Severity = "negligible"
				rec.Note = "Debian rates this unimportant: not a security issue in practice"
			case "end-of-life":
				rec.Note = "no longer supported by Debian security"
			default:
				if rec.Status == Open {
					rec.Note = "Debian has not rated it, and the export does not separate entries still undetermined"
				}
			}
			d.add(rec)
		}
		return nil
	})
}

// naming reads only the advisories whose text holds an ecosystem's name, since no
// other one can yield a record of it.
func naming(ecosystem string, parse func([]byte) (osvRecord, error)) func([]byte) (osvRecord, error) {
	name := []byte(ecosystem)
	return func(raw []byte) (osvRecord, error) {
		if !bytes.Contains(raw, name) {
			return osvRecord{}, nil
		}
		return parse(raw)
	}
}

// parseRanged reads an advisory of a source that states ranges, without the lists of
// versions and binary packages.
func parseRanged(raw []byte) (osvRecord, error) { return parseOSV(prune(raw, "versions", "binaries")) }

// parseOSV reads one advisory.
func parseOSV(raw []byte) (osvRecord, error) {
	var r osvRecord
	err := json.Unmarshal(raw, &r)
	return r, err
}

type osvRange struct {
	Type   string `json:"type"`
	Events []struct {
		Introduced   string `json:"introduced"`
		Fixed        string `json:"fixed"`
		LastAffected string `json:"last_affected"`
	} `json:"events"`
}

type osvRecord struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Related   []string `json:"related"`
	Upstream  []string `json:"upstream"`
	Summary   string   `json:"summary"`
	Withdrawn string   `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		// Versions is decoded only where there is no range: it is the bulk of a
		// distribution's export.
		Versions          json.RawMessage `json:"versions"`
		Ranges            []osvRange      `json:"ranges"`
		EcosystemSpecific struct {
			UbuntuPriority string `json:"ubuntu_priority"`
			Urgency        string `json:"urgency"`
			// CustomRanges are the Go database's ranges in versions that are not module
			// versions, such as a 2.2.0 tag of a module without a /v2 path.
			CustomRanges []osvRange `json:"custom_ranges"`
		} `json:"ecosystem_specific"`
		DatabaseSpecific struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
	} `json:"affected"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

func (r osvRecord) cvss() (float64, string) {
	for _, s := range r.Severity {
		if score, ok := osv.CVSS3Score(s.Score); ok {
			return score, s.Score
		}
	}
	return 0, ""
}

func severityName(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "critical"
	case "high", "important":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low":
		return "low"
	case "negligible":
		return "negligible"
	}
	return ""
}

// ubuntu reads Canonical's OSV records for one release, by source package.
func (f *Fetcher) ubuntu(ctx context.Context, d *Dataset, version string) error {
	release := version
	// Even-year April releases are long-term support and are named so.
	if y, m, ok := strings.Cut(version, "."); ok && m == "04" && len(y) == 2 && (y[1]-'0')%2 == 0 {
		release += ":LTS"
	}
	public, pro := "Ubuntu:"+release, "Ubuntu:Pro:"+release
	// The export of one release, "Ubuntu:24.04:LTS/all.zip", is no longer rebuilt
	// (last in October 2024), so the export of all releases is read.
	d.URL = ubuntuExport
	return zipped(ctx, f, d.URL, func(name string) bool { return strings.HasPrefix(name, "UBUNTU-CVE-") }, naming(":"+release, parseRanged), func(r osvRecord) error {
		if r.Withdrawn != "" {
			return nil
		}
		id := strings.TrimPrefix(r.ID, "UBUNTU-")
		score, vector := r.cvss()
		// A release entry says whether it is fixed; a Pro entry may name the only fix.
		found := map[string]Record{}
		for _, a := range r.Affected {
			if a.Package.Ecosystem != public && a.Package.Ecosystem != pro {
				continue
			}
			rec := Record{Package: a.Package.Name, ID: id, Status: Open, CVSS: score, Vector: vector,
				Severity: severityName(a.EcosystemSpecific.UbuntuPriority)}
			for _, rg := range a.Ranges {
				for _, e := range rg.Events {
					if e.Fixed != "" {
						rec.Status, rec.Fixed = Fixed, e.Fixed
					}
				}
			}
			switch {
			case rec.Status == Open:
				rec.Note = "Ubuntu's export does not separate entries still awaiting triage"
			case a.Package.Ecosystem == pro:
				rec.Note = "the fix is delivered through Ubuntu Pro"
			}
			if old, ok := found[rec.Package]; !ok || (old.Status == Open && rec.Status == Fixed) {
				found[rec.Package] = rec
			}
		}
		for _, name := range slices.Sorted(maps.Keys(found)) {
			d.add(found[name])
		}
		return nil
	})
}

// alpine reads the secdb of one branch. It lists fixes only.
func (f *Fetcher) alpine(ctx context.Context, d *Dataset, branch string) error {
	d.URL = alpineURL + branch + "/"
	d.Window = "Alpine secdb lists only vulnerabilities that have a fixed package; unfixed ones are unknown"
	d.Gaps = append(d.Gaps, d.Window)
	for _, repo := range []string{"main", "community"} {
		var doc struct {
			Packages []struct {
				Pkg struct {
					Name     string              `json:"name"`
					Secfixes map[string][]string `json:"secfixes"`
				} `json:"pkg"`
			} `json:"packages"`
		}
		if err := f.json(ctx, d.URL+repo+".json", &doc); err != nil {
			return err
		}
		for _, p := range doc.Packages {
			for version, ids := range p.Pkg.Secfixes {
				if version == "0" {
					continue // never affected
				}
				for _, entry := range ids {
					// An entry is "CVE-x" or "CVE-x GHSA-y (note)".
					fields := strings.Fields(entry)
					if len(fields) == 0 {
						continue
					}
					rec := Record{Package: p.Pkg.Name, ID: fields[0], Fixed: version, Status: Fixed}
					for _, a := range fields[1:] {
						if strings.HasPrefix(a, "CVE-") || strings.HasPrefix(a, "GHSA-") {
							rec.Aliases = append(rec.Aliases, a)
						}
					}
					d.add(rec)
				}
			}
		}
	}
	return nil
}

// rhelEcosystem reports whether an OSV ecosystem is a main stream of one Red Hat
// Enterprise Linux major release. Extended update support streams are not.
func rhelEcosystem(ecosystem, major string) bool {
	rest, ok := strings.CutPrefix(ecosystem, "Red Hat:enterprise_linux:"+major)
	return ok && (rest == "" || strings.HasPrefix(rest, "::") || strings.HasPrefix(rest, "."))
}

// debianArchive keeps the advisories Debian published for a release before its support
// ended. Nothing newer and nothing unfixed is in it, which the dataset records as a gap.
func (f *Fetcher) debianArchive(ctx context.Context, d *Dataset, codename, version string) error {
	err := f.errata(ctx, d, "Debian", func(e string) bool { return e == "Debian:"+version })
	d.Window = "advisories Debian published for " + codename + " while it was supported"
	d.Gaps = append(d.Gaps, "Debian no longer supports "+codename+": only fixes published before then are matched; newer and unfixed vulnerabilities are unknown")
	return err
}

// errata reads advisories that exist only for fixes: AlmaLinux, Rocky Linux, Red Hat,
// openSUSE and the archive of retired Debian releases.
func (f *Fetcher) errata(ctx context.Context, d *Dataset, dir string, keep func(ecosystem string) bool) error {
	d.URL = osvBucket + dir + "/all.zip"
	d.Window = "errata list only vulnerabilities that have a fixed package; unfixed ones are unknown"
	seen := keySet{}
	return zipped(ctx, f, d.URL, func(string) bool { return true }, parseRanged, func(r osvRecord) error {
		if r.Withdrawn != "" {
			return nil
		}
		var ids []string
		for _, id := range append(append(append([]string{}, r.Aliases...), r.Upstream...), r.Related...) {
			if strings.HasPrefix(id, "CVE-") && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
		if len(ids) == 0 {
			ids = []string{r.ID}
		}
		severity, _, _ := strings.Cut(r.Summary, ":")
		score, vector := r.cvss()
		for _, a := range r.Affected {
			if !keep(a.Package.Ecosystem) {
				continue
			}
			for _, rg := range a.Ranges {
				for _, e := range rg.Events {
					if e.Fixed == "" {
						continue
					}
					for _, id := range ids {
						// One fix is listed once per repository that ships it.
						if !seen.add(a.Package.Name, id, e.Fixed) {
							continue
						}
						rec := Record{Package: a.Package.Name, ID: id, Fixed: e.Fixed, Status: Fixed, Severity: severityName(severity), CVSS: score, Vector: vector}
						if id != r.ID {
							rec.Aliases = []string{r.ID}
						}
						d.add(rec)
					}
				}
			}
		}
		return nil
	})
}
