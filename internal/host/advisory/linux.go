package advisory

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/lafke/lafke/internal/osv"
)

const (
	debianURL = "https://security-tracker.debian.org/tracker/data/json"
	alpineURL = "https://secdb.alpinelinux.org/"
	archURL   = "https://security.archlinux.org/issues/all.json"
	osvBucket = "https://osv-vulnerabilities.storage.googleapis.com/"
)

var errRetired = errors.New("the tracker lists nothing for this release; Debian removes releases it no longer supports")

// debian reads the Debian Security Tracker, keeping one release.
func (f *Fetcher) debian(ctx context.Context, d *Dataset, codename string) error {
	d.URL = debianURL
	return f.reading(ctx, debianURL, func(r io.Reader) error {
		dec := json.NewDecoder(r)
		if t, err := dec.Token(); err != nil || t != json.Delim('{') {
			return errors.New("not a tracker export")
		}
		// One source package at a time: the export is far larger than what is kept.
		for dec.More() {
			t, err := dec.Token()
			if err != nil {
				return err
			}
			pkg, ok := t.(string)
			if !ok {
				return errors.New("unexpected structure")
			}
			var cves map[string]struct {
				Releases map[string]struct {
					Status  string `json:"status"`
					Fixed   string `json:"fixed_version"`
					Urgency string `json:"urgency"`
					NoDSA   string `json:"nodsa"`
				} `json:"releases"`
			}
			if err := dec.Decode(&cves); err != nil {
				return err
			}
			for id, cve := range cves {
				rel, ok := cve.Releases[codename]
				if !ok {
					continue
				}
				rec := Record{Package: pkg, ID: id, Note: rel.NoDSA}
				switch rel.Status {
				case "resolved":
					// Version 0 is the tracker's "never affected".
					if rel.Fixed == "0" || rel.Fixed == "" {
						continue
					}
					rec.Status, rec.Fixed = Fixed, rel.Fixed
				case "open":
					rec.Status = Open
				default:
					rec.Status = Unknown
				}
				switch rel.Urgency {
				case "high", "medium", "low":
					rec.Severity = rel.Urgency
				case "unimportant":
					rec.Severity = "negligible"
					rec.Note = "Debian rates this unimportant: not a security issue in practice"
				case "end-of-life":
					rec.Note = "no longer supported by Debian security"
				}
				d.Records = append(d.Records, rec)
			}
		}
		if len(d.Records) == 0 {
			return errRetired
		}
		return nil
	})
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
		Versions []string `json:"versions"`
		Ranges   []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced   string `json:"introduced"`
				Fixed        string `json:"fixed"`
				LastAffected string `json:"last_affected"`
			} `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific struct {
			UbuntuPriority string `json:"ubuntu_priority"`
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
	d.URL = osvBucket + public + "/all.zip"
	return f.zipped(ctx, d.URL, func(name string) bool { return strings.HasPrefix(name, "UBUNTU-CVE-") }, func(raw []byte) error {
		var r osvRecord
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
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
			if a.Package.Ecosystem == pro && rec.Fixed != "" {
				rec.Note = "the fix is delivered through Ubuntu Pro"
			}
			if old, ok := found[rec.Package]; !ok || (old.Status == Open && rec.Status == Fixed) {
				found[rec.Package] = rec
			}
		}
		for _, rec := range found {
			d.Records = append(d.Records, rec)
		}
		return nil
	})
}

// alpine reads the secdb of one branch. It lists fixes only.
func (f *Fetcher) alpine(ctx context.Context, d *Dataset, branch string) error {
	d.URL = alpineURL + branch + "/"
	d.Window = "Alpine secdb lists only vulnerabilities that have a fixed package; unfixed ones are unknown"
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
					d.Records = append(d.Records, rec)
				}
			}
		}
	}
	return nil
}

func (f *Fetcher) arch(ctx context.Context, d *Dataset) error {
	d.URL = archURL
	var groups []struct {
		Name     string   `json:"name"`
		Packages []string `json:"packages"`
		Status   string   `json:"status"`
		Severity string   `json:"severity"`
		Fixed    *string  `json:"fixed"`
		Issues   []string `json:"issues"`
	}
	if err := f.json(ctx, archURL, &groups); err != nil {
		return err
	}
	for _, g := range groups {
		if g.Status == "Not affected" {
			continue
		}
		for _, pkg := range g.Packages {
			for _, id := range g.Issues {
				rec := Record{Package: pkg, ID: id, Aliases: []string{g.Name}, Severity: severityName(g.Severity), Status: Open}
				switch {
				case g.Fixed != nil && *g.Fixed != "":
					rec.Status, rec.Fixed = Fixed, *g.Fixed
				case g.Status == "Unknown":
					rec.Status = Unknown
				}
				d.Records = append(d.Records, rec)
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

// retiredDebian maps the releases the security tracker no longer lists to the version
// OSV names them by.
var retiredDebian = map[string]string{"stretch": "9", "buster": "10", "bullseye": "11"}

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
	seen := map[[3]string]bool{}
	return f.zipped(ctx, d.URL, func(string) bool { return true }, func(raw []byte) error {
		var r osvRecord
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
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
						key := [3]string{a.Package.Name, id, e.Fixed}
						if seen[key] {
							continue
						}
						seen[key] = true
						rec := Record{Package: a.Package.Name, ID: id, Fixed: e.Fixed, Status: Fixed, Severity: severityName(severity), CVSS: score, Vector: vector}
						if id != r.ID {
							rec.Aliases = []string{r.ID}
						}
						d.Records = append(d.Records, rec)
					}
				}
			}
		}
		return nil
	})
}
