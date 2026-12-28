package advisory

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"iter"
	"strconv"
	"strings"
)

const suseOVALURL = "https://ftp.suse.com/pub/projects/security/oval/"

type suseCriteria struct {
	Criteria  []suseCriteria `xml:"criteria"`
	Criterion []struct {
		Test    string `xml:"test_ref,attr"`
		Comment string `xml:"comment,attr"`
	} `xml:"criterion"`
}

// packages adds what the criteria name. SUSE calls a package with no released fix
// affected, and names a fixed build as installed, with a test that holds for older ones.
func (c suseCriteria) packages(affected map[string]bool, fixed map[string]string) {
	for _, x := range c.Criterion {
		if name, ok := strings.CutSuffix(x.Comment, " is affected"); ok && name != "" && !strings.Contains(name, " ") {
			affected[name] = true
		}
		// name-version-release
		if build, ok := strings.CutSuffix(x.Comment, " is installed"); ok && !strings.Contains(build, " ") {
			if parts := strings.Split(build, "-"); len(parts) > 2 {
				fixed[strings.Join(parts[:len(parts)-2], "-")] = x.Test
			}
		}
	}
	for _, x := range c.Criteria {
		x.packages(affected, fixed)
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

// suse adds what SUSE states for one openSUSE release, fixed builds and packages with
// no released fix, from the OVAL file that includes both. The errata in OSV do not list
// the fixes a release inherited from SUSE Linux Enterprise.
func (f *Fetcher) suse(ctx context.Context, d *Dataset, release string) error {
	name := "opensuse.leap." + release
	if release == "tumbleweed" {
		name = "opensuse.tumbleweed"
	}
	var records iter.Seq[Record]
	err := f.reading(ctx, suseOVALURL+name+"-affected.xml.bz2", func(r io.Reader) error {
		var err error
		records, err = readSUSEOVAL(r)
		return err
	})
	if err != nil {
		return err
	}
	for rec := range records {
		d.add(rec)
	}
	return nil
}

type suseElement struct {
	ID    string `xml:"id,attr"`
	State struct {
		Ref string `xml:"state_ref,attr"`
	} `xml:"state"`
	EVR struct {
		Operation string `xml:"operation,attr"`
		Value     string `xml:",chardata"`
	} `xml:"evr"`
}

// readSUSEOVAL reads the whole file before it returns any record. A release has
// hundreds of thousands, so they are built one at a time, from shared strings.
func readSUSEOVAL(r io.Reader) (iter.Seq[Record], error) {
	dec := xml.NewDecoder(r)
	names := map[string]string{}
	shared := func(s string) string {
		if v, ok := names[s]; ok {
			return v
		}
		s = strings.Clone(s)
		names[s] = s
		return s
	}
	// A fixed build's version is in a state its test names, both after the definitions.
	type build struct{ pkg, test string }
	type entry struct {
		rec      Record
		affected []string
		fixed    []build
	}
	var entries []entry
	tests, states := map[string]string{}, map[string]string{}
	wanted := map[string]bool{}
	for {
		token, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file ends before its states do")
		}
		if err != nil {
			return nil, err
		}
		if end, ok := token.(xml.EndElement); ok && end.Name.Local == "states" {
			break
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		switch start.Name.Local {
		case "rpminfo_test", "rpminfo_state":
			var e suseElement
			if err := dec.DecodeElement(&e, &start); err != nil {
				return nil, err
			}
			if start.Name.Local == "rpminfo_test" {
				if wanted[e.ID] {
					tests[e.ID] = e.State.Ref
				}
			} else if e.EVR.Operation == "less than" {
				states[e.ID] = strings.TrimPrefix(strings.TrimSpace(e.EVR.Value), "0:")
			}
			continue
		case "definition":
		default:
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
		affected, fixed := map[string]bool{}, map[string]string{}
		for _, c := range def.Criteria {
			c.packages(affected, fixed)
		}
		// The kernel's source package builds no kernel; each flavor is built from its own.
		if affected["kernel-source"] {
			affected["kernel-default"], affected["kernel-rt"], affected["kernel-64kb"] = true, true, true
		}
		e := entry{rec: Record{ID: id, Severity: severityName(def.Metadata.Advisory.Severity)}}
		for _, c := range def.Metadata.Advisory.CVE {
			if strings.HasPrefix(c.Text, id+" at SUSE") {
				score, vector, _ := strings.Cut(c.CVSS, "/")
				e.rec.CVSS, _ = strconv.ParseFloat(score, 64)
				e.rec.Vector = shared(vector)
			}
		}
		for pkg := range affected {
			e.affected = append(e.affected, shared(SourceKey(pkg)))
		}
		for pkg, test := range fixed {
			test = shared(test)
			wanted[test] = true
			e.fixed = append(e.fixed, build{shared(pkg), test})
		}
		entries = append(entries, e)
	}
	if len(entries) == 0 {
		return nil, errors.New("no definition could be read; the format may have changed")
	}
	return func(yield func(Record) bool) {
		for _, e := range entries {
			rec := e.rec
			rec.Status = Open
			for _, pkg := range e.affected {
				if rec.Package = pkg; !yield(rec) {
					return
				}
			}
			rec.Status = Fixed
			for _, b := range e.fixed {
				rec.Package = b.pkg
				// A test without an upper bound names no fixed version.
				if rec.Fixed = states[tests[b.test]]; rec.Fixed != "" && !yield(rec) {
					return
				}
			}
		}
	}, nil
}
