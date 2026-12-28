package advisory

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"
)

const suseOVALURL = "https://ftp.suse.com/pub/projects/security/oval/"

type suseCriteria struct {
	Criteria  []suseCriteria `xml:"criteria"`
	Criterion []struct {
		Comment string `xml:"comment,attr"`
	} `xml:"criterion"`
}

// affected adds the packages the criteria call affected, which is how SUSE writes a
// vulnerability that has no released fix.
func (c suseCriteria) affected(into map[string]bool) {
	for _, x := range c.Criterion {
		if name, ok := strings.CutSuffix(x.Comment, " is affected"); ok && name != "" && !strings.Contains(name, " ") {
			into[name] = true
		}
	}
	for _, x := range c.Criteria {
		x.affected(into)
	}
}

type suseDefinition struct {
	Class    string `xml:"class,attr"`
	Metadata struct {
		Title    string `xml:"title"`
		Advisory struct {
			Severity string `xml:"severity"`
			CVE      []struct {
				Text string `xml:",chardata"`
				CVSS string `xml:"cvss3,attr"`
			} `xml:"cve"`
		} `xml:"advisory"`
	} `xml:"metadata"`
	Criteria []suseCriteria `xml:"criteria"`
}

// suseUnfixed adds what SUSE lists as affecting one openSUSE release with no fix, from
// the OVAL file that includes it.
func (f *Fetcher) suseUnfixed(ctx context.Context, d *Dataset, release string) error {
	name := "opensuse.leap." + release
	if release == "tumbleweed" {
		name = "opensuse.tumbleweed"
	}
	var records []Record
	err := f.reading(ctx, suseOVALURL+name+"-affected.xml.bz2", func(r io.Reader) error {
		var err error
		records, err = readSUSEOVAL(r)
		return err
	})
	if err != nil {
		return err
	}
	for _, rec := range records {
		d.add(rec)
	}
	return nil
}

func readSUSEOVAL(r io.Reader) ([]Record, error) {
	dec := xml.NewDecoder(r)
	var out []Record
	definitions := 0
	for {
		token, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file ends before its definitions do")
		}
		if err != nil {
			return nil, err
		}
		if end, ok := token.(xml.EndElement); ok && end.Name.Local == "definitions" {
			if definitions == 0 {
				return nil, errors.New("no definition could be read; the format may have changed")
			}
			return out, nil
		}
		start, ok := token.(xml.StartElement)
		if !ok || start.Name.Local != "definition" {
			continue
		}
		var def suseDefinition
		if err := dec.DecodeElement(&def, &start); err != nil {
			return nil, err
		}
		id := strings.TrimSpace(def.Metadata.Title)
		if def.Class != "vulnerability" || !strings.HasPrefix(id, "CVE-") {
			continue
		}
		definitions++
		names := map[string]bool{}
		for _, c := range def.Criteria {
			c.affected(names)
		}
		// The kernel's source package builds no kernel; each flavor is built from its own.
		if names["kernel-source"] {
			names["kernel-default"], names["kernel-rt"], names["kernel-64kb"] = true, true, true
		}
		rec := Record{ID: id, Status: Open, Severity: severityName(def.Metadata.Advisory.Severity)}
		for _, c := range def.Metadata.Advisory.CVE {
			if strings.HasPrefix(c.Text, id+" at SUSE") {
				score, vector, _ := strings.Cut(c.CVSS, "/")
				rec.CVSS, _ = strconv.ParseFloat(score, 64)
				rec.Vector = vector
			}
		}
		for pkg := range names {
			rec.Package = SourceKey(pkg)
			out = append(out, rec)
		}
	}
}
