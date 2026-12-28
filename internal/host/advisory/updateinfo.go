package advisory

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"slices"
	"strings"
)

const rockyRepoURL = "https://download.rockylinux.org/pub/rocky/"

// rockyUpdateInfo adds the errata Rocky Linux publishes with its repositories, as dnf
// reads them. The OSV export lacks many of them.
func (f *Fetcher) rockyUpdateInfo(ctx context.Context, d *Dataset, major string) error {
	builder := "CRB"
	if major == "8" {
		builder = "PowerTools"
	}
	seen := keySet{}
	for _, repo := range []string{"BaseOS", "AppStream", builder} {
		base := rockyRepoURL + major + "/" + repo + "/x86_64/os/"
		var index struct {
			Data []struct {
				Type     string `xml:"type,attr"`
				Location struct {
					Href string `xml:"href,attr"`
				} `xml:"location"`
			} `xml:"data"`
		}
		if err := f.reading(ctx, base+"repodata/repomd.xml", func(r io.Reader) error { return xml.NewDecoder(r).Decode(&index) }); err != nil {
			return err
		}
		found := false
		for _, x := range index.Data {
			href := x.Location.Href
			if x.Type != "updateinfo" || !strings.HasPrefix(href, "repodata/") || strings.Contains(href, "..") || strings.ContainsAny(href, "?#") {
				continue
			}
			found = true
			var records []Record
			if err := f.reading(ctx, base+href, func(r io.Reader) error {
				var err error
				records, err = readUpdateInfo(r)
				return err
			}); err != nil {
				return err
			}
			for _, rec := range records {
				if seen.add(rec.Package, rec.ID, rec.Fixed) {
					d.add(rec)
				}
			}
		}
		if !found {
			return errors.New("the repository lists no errata")
		}
	}
	return nil
}

func readUpdateInfo(r io.Reader) ([]Record, error) {
	dec := xml.NewDecoder(r)
	var out []Record
	entries := 0
	for {
		token, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file ends before its errata do")
		}
		if err != nil {
			return nil, err
		}
		if end, ok := token.(xml.EndElement); ok && end.Name.Local == "updates" {
			// A repository may hold no security erratum; none of any kind is another format.
			if entries == 0 {
				return nil, errors.New("no erratum could be read; the format may have changed")
			}
			return out, nil
		}
		start, ok := token.(xml.StartElement)
		if !ok || start.Name.Local != "update" {
			continue
		}
		var u struct {
			Type       string `xml:"type,attr"`
			ID         string `xml:"id"`
			Severity   string `xml:"severity"`
			References []struct {
				Type string `xml:"type,attr"`
				ID   string `xml:"id,attr"`
			} `xml:"references>reference"`
			Packages []struct {
				Name    string `xml:"name,attr"`
				Epoch   string `xml:"epoch,attr"`
				Version string `xml:"version,attr"`
				Release string `xml:"release,attr"`
				Source  string `xml:"src,attr"`
			} `xml:"pkglist>collection>package"`
		}
		if err := dec.DecodeElement(&u, &start); err != nil {
			return nil, err
		}
		entries++
		if u.Type != "security" {
			continue
		}
		var ids []string
		for _, ref := range u.References {
			if ref.Type == "cve" && strings.HasPrefix(ref.ID, "CVE-") && !slices.Contains(ids, ref.ID) {
				ids = append(ids, ref.ID)
			}
		}
		for _, p := range u.Packages {
			if p.Name == "" || p.Version == "" || p.Release == "" {
				continue
			}
			fixed := p.Version + "-" + p.Release
			if p.Epoch != "" && p.Epoch != "0" {
				fixed = p.Epoch + ":" + fixed
			}
			// A binary that carries its source's version stands for the source build, which
			// also covers the binaries a repository's errata leave out.
			source, follows := strings.CutSuffix(p.Source, "-"+p.Version+"-"+p.Release+".src.rpm")
			for _, id := range ids {
				rec := Record{Package: p.Name, ID: id, Aliases: []string{u.ID}, Fixed: fixed, Status: Fixed, Severity: severityName(u.Severity)}
				out = append(out, rec)
				if follows && source != "" {
					rec.Package = SourceKey(source)
					out = append(out, rec)
				}
			}
		}
	}
}
