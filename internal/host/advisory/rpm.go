package advisory

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

const (
	rockyTrackerURL = "https://errata.rockylinux.org/api/v3/tracker/cves"
	redHatOVALURL   = "https://security.access.redhat.com/data/oval/v2/"
)

// SourceKey is the name a record is stored under when its publisher names source
// packages in a dataset whose errata name binary ones.
func SourceKey(source string) string { return "src:" + source }

// ModuleKey is the name of a source package built for one module stream.
func ModuleKey(source, stream string) string { return "module:" + source + ":" + stream }

// rockyInvestigating adds the CVEs Rocky Linux lists as under investigation. Its other
// states are not read: "not shipped" is not a statement that a system is unaffected.
func (f *Fetcher) rockyInvestigating(ctx context.Context, d *Dataset, major string) error {
	const limit, maxPages = 100, 1000
	seen := map[[2]string]bool{}
	rows, total := 0, 0
	var added []Record
	for page := 1; page <= maxPages; page++ {
		var doc struct {
			Data []struct {
				CVE       string `json:"cve"`
				Component string `json:"component"`
				Severity  string `json:"severity"`
				Status    string `json:"statusCode"`
				CVSS      string `json:"cvssV3Score"`
			} `json:"data"`
			Meta struct {
				Total int `json:"total"`
			} `json:"meta"`
		}
		url := rockyTrackerURL + "?product=Rocky%20Linux%20" + major + "&status=under_investigation&limit=" + strconv.Itoa(limit) + "&page=" + strconv.Itoa(page)
		if err := f.json(ctx, url, &doc); err != nil {
			return err
		}
		total = doc.Meta.Total
		rows += len(doc.Data)
		for _, x := range doc.Data {
			key := [2]string{x.Component, x.CVE}
			if x.Status != "under_investigation" || x.Component == "" || !strings.HasPrefix(x.CVE, "CVE-") || seen[key] {
				continue
			}
			seen[key] = true
			score, _ := strconv.ParseFloat(x.CVSS, 64)
			added = append(added, Record{Package: SourceKey(x.Component), ID: x.CVE, Status: Investigating, Severity: severityName(x.Severity), CVSS: score})
		}
		if len(doc.Data) == 0 || rows >= total {
			break
		}
	}
	if rows < total {
		return fmt.Errorf("the list was cut short: %d of %d rows", rows, total)
	}
	if total > 0 && len(added) == 0 {
		return errors.New("no row could be read; the format may have changed")
	}
	for _, rec := range added {
		d.add(rec)
	}
	return nil
}

type ovalDefinition struct {
	Class    string `xml:"class,attr"`
	Metadata struct {
		References []struct {
			Source string `xml:"source,attr"`
			ID     string `xml:"ref_id,attr"`
		} `xml:"reference"`
		Advisory struct {
			Severity string `xml:"severity"`
			CVE      []struct {
				ID   string `xml:",chardata"`
				CVSS string `xml:"cvss3,attr"`
			} `xml:"cve"`
			Resolutions []struct {
				State      string   `xml:"state,attr"`
				Components []string `xml:"component"`
			} `xml:"affected>resolution"`
		} `xml:"advisory"`
	} `xml:"metadata"`
}

// redHatUnfixed reads what Red Hat lists as affecting one major release with no fix,
// from the OVAL file that includes unpatched vulnerabilities. Red Hat publishes none
// for releases after 9.
func (f *Fetcher) redHatUnfixed(ctx context.Context, major string) ([]Record, error) {
	url := redHatOVALURL + "RHEL" + major + "/rhel-" + major + "-including-unpatched.oval.xml.bz2"
	var out []Record
	err := f.reading(ctx, url, func(r io.Reader) error {
		var err error
		out, err = readOVAL(r)
		return err
	})
	return out, err
}

// kernelExtra reports a kernel package that is not the kernel itself. Only the running
// kernel is evaluated, and Red Hat repeats every kernel CVE under dozens of these.
func kernelExtra(name string) bool {
	switch name {
	case "kernel-core", "kernel-rt-core":
		return false
	}
	return name == "kernel" || name == "kernel-rt" || strings.HasPrefix(name, "kernel-")
}

func readOVAL(r io.Reader) ([]Record, error) {
	dec := xml.NewDecoder(r)
	var out []Record
	seen := map[[3]string]bool{}
	for {
		token, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file ends before its definitions do")
		}
		if err != nil {
			return nil, err
		}
		// Everything after the definitions describes tests this reader does not need.
		if end, ok := token.(xml.EndElement); ok && end.Name.Local == "definitions" {
			return out, nil
		}
		start, ok := token.(xml.StartElement)
		if !ok || start.Name.Local != "definition" {
			continue
		}
		var def ovalDefinition
		if err := dec.DecodeElement(&def, &start); err != nil {
			return nil, err
		}
		if def.Class != "vulnerability" {
			continue
		}
		var ids []string
		for _, ref := range def.Metadata.References {
			if ref.Source == "CVE" && !slices.Contains(ids, ref.ID) {
				ids = append(ids, ref.ID)
			}
		}
		for _, res := range def.Metadata.Advisory.Resolutions {
			status, note := Open, ""
			switch res.State {
			case "Affected":
			case "Will not fix":
				note = "Red Hat will not fix it"
			case "Fix deferred":
				note = "Red Hat has deferred the fix"
			case "Out of support scope":
				note = "outside the scope of support"
			case "Under investigation":
				status = Investigating
			default:
				continue
			}
			// Components name binary packages.
			for _, component := range res.Components {
				key := component
				// A module component is written module:stream/package.
				if module, name, ok := strings.Cut(component, "/"); ok {
					_, stream, _ := strings.Cut(module, ":")
					key = ModuleKey(name, stream)
				}
				if kernelExtra(key) {
					continue
				}
				for _, id := range ids {
					if seen[[3]string{key, id, res.State}] {
						continue
					}
					seen[[3]string{key, id, res.State}] = true
					rec := Record{Package: key, ID: id, Status: status, Note: note, Severity: severityName(def.Metadata.Advisory.Severity)}
					for _, c := range def.Metadata.Advisory.CVE {
						if c.ID != id {
							continue
						}
						score, vector, _ := strings.Cut(c.CVSS, "/")
						rec.CVSS, _ = strconv.ParseFloat(score, 64)
						rec.Vector = vector
					}
					out = append(out, rec)
				}
			}
		}
	}
}

// unfixedRPM adds what is known to be unfixed to a dataset of errata. A list that cannot
// be read leaves a gap, never a silent omission.
func (f *Fetcher) unfixedRPM(ctx context.Context, d *Dataset, distro, major string) {
	const fixedOnly = "vulnerabilities with no fix are unknown"
	switch distro {
	case "opensuse":
		if err := f.suse(ctx, d, major); err != nil {
			d.Gaps = append(d.Gaps, "SUSE's OVAL could not be read, so vulnerabilities with no fix are unknown and fixes inherited from SUSE Linux Enterprise are missing")
			return
		}
		d.Window = "errata, and what SUSE lists as fixed or as affected with no released fix"
	case "rocky":
		if err := f.rockyUpdateInfo(ctx, d, major); err != nil {
			d.Gaps = append(d.Gaps, "Rocky Linux's repository errata could not be read, and the OSV export is missing advisories")
		}
		if err := f.rockyInvestigating(ctx, d, major); err != nil {
			d.Gaps = append(d.Gaps, "Rocky Linux's list of CVEs under investigation could not be read, so "+fixedOnly)
			return
		}
		d.Window = "errata, and the CVEs Rocky Linux lists as under investigation; Rocky Linux publishes no list of confirmed unfixed vulnerabilities"
		d.Gaps = append(d.Gaps, "Rocky Linux publishes no list of confirmed unfixed vulnerabilities, so those are unknown")
	case "rhel", "almalinux":
		release, err := strconv.Atoi(major)
		if err != nil || release < 8 {
			d.Gaps = append(d.Gaps, "Red Hat publishes no machine readable list lafke reads for release "+major+", so "+fixedOnly)
			return
		}
		// Red Hat speaks for its own builds. For AlmaLinux it is only a lead.
		add := func(rec Record) {
			if distro == "almalinux" {
				rec.Status = Potential
				rec.Note = "Red Hat lists this for its own build; AlmaLinux has not said whether its package is affected"
			}
			d.add(rec)
		}
		// Releases after 9 have no OVAL file, so the CSAF VEX archive is read.
		if release <= 9 {
			var records []Record
			if records, err = f.redHatUnfixed(ctx, major); err == nil {
				for _, rec := range records {
					add(rec)
				}
			}
		} else {
			err = f.redHatVEX(ctx, major, add)
		}
		if err != nil {
			d.Gaps = append(d.Gaps, "Red Hat's list of unfixed vulnerabilities could not be read, so "+fixedOnly)
			return
		}
		d.Window = "errata, and what Red Hat lists as unfixed or under investigation"
		if distro == "almalinux" {
			d.Window = "AlmaLinux errata; what Red Hat lists as unfixed is reported as possibly affecting AlmaLinux, not as confirmed"
		}
	}
}
