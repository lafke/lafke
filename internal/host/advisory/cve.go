package advisory

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The CVE Program publishes every record as one archive per release of CVE List V5.
// Its terms of use grant use, reproduction and redistribution with attribution:
// https://www.cve.org/legal/termsofuse
const (
	cveReleaseURL  = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest"
	cveAssetPrefix = "https://github.com/CVEProject/cvelistV5/releases/download/"
	cveAssetSuffix = "_all_CVEs_at_midnight.zip.zip"
	maxCVEArchive  = 4 << 30
	maxCVEInner    = 8 << 30
	maxCVERecord   = 8 << 20
)

// cveCNAs are the numbering authorities whose own records lafke reads, and the needle
// that lets every other record be skipped without parsing it.
var cveCNAs = [][]byte{[]byte(`"apple"`), []byte(`"openssl"`), []byte(`"PSF"`), []byte(`"php"`), []byte(`"git"`), []byte(`"openjs"`)}

// cve downloads the whole list and keeps the records of the CNAs that publish machine
// readable versions for their own products.
func (f *Fetcher) cve(ctx context.Context, d *Dataset) error {
	var release struct {
		Tag    string `json:"tag_name"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := f.json(ctx, cveReleaseURL, &release); err != nil {
		return err
	}
	url := ""
	for _, a := range release.Assets {
		if strings.HasSuffix(a.Name, cveAssetSuffix) && strings.HasPrefix(a.URL, cveAssetPrefix) {
			url = a.URL
		}
	}
	if url == "" {
		return fmt.Errorf("release %q has no full archive", release.Tag)
	}
	d.URL = url
	d.Window = "covers CVE records published by Apple, OpenSSL, the Python Software Foundation, the PHP Group, the git project and the OpenJS Foundation for Node.js; " +
		"CVE is a registered trademark of The MITRE Corporation and the records are used under the CVE terms of use"

	outer, err := f.download(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	defer f.release(outer)
	inner, err := innerArchive(outer, f.Dir)
	if err != nil {
		return fmt.Errorf("%s: %w", url, err)
	}
	defer discard(inner)
	z, err := openZip(inner)
	if err != nil {
		return fmt.Errorf("%s: %w", url, err)
	}
	released := map[string]string{}
	unread := 0
	for _, entry := range z.File {
		if !strings.HasSuffix(entry.Name, ".json") {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		r, err := entry.Open()
		if err != nil {
			return fmt.Errorf("%s: %s: %w", url, entry.Name, err)
		}
		raw, err := io.ReadAll(io.LimitReader(r, maxCVERecord))
		r.Close()
		if err != nil {
			return fmt.Errorf("%s: %s: %w", url, entry.Name, err)
		}
		if !slices.ContainsFunc(cveCNAs, func(n []byte) bool { return bytes.Contains(raw, n) }) {
			continue
		}
		var rec cveRecord
		if json.Unmarshal(raw, &rec) != nil {
			unread++
			continue
		}
		records, skipped := rec.records()
		unread += skipped
		for _, x := range records {
			if x.Package != "macos" {
				continue
			}
			// The first publication naming a fixed version dates that release.
			if old, ok := released[x.Fixed]; x.Fixed != "" && (!ok || x.Published < old) {
				released[x.Fixed] = x.Published
			}
		}
		for _, rec := range records {
			d.add(rec)
		}
	}
	for version, date := range released {
		d.Releases = append(d.Releases, Release{Version: version, Date: date})
	}
	slices.SortFunc(d.Releases, func(a, b Release) int { return strings.Compare(a.Version, b.Version) })
	if unread > 0 {
		d.Window += fmt.Sprintf("; %d version entries could not be read", unread)
	}
	return nil
}

func openZip(f *os.File) (*zip.Reader, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return zip.NewReader(f, info.Size())
}

// innerArchive unpacks the zip the release asset wraps into a temporary file.
func innerArchive(outer *os.File, dir string) (*os.File, error) {
	z, err := openZip(outer)
	if err != nil {
		return nil, err
	}
	for _, entry := range z.File {
		if !strings.HasSuffix(entry.Name, ".zip") {
			continue
		}
		r, err := entry.Open()
		if err != nil {
			return nil, err
		}
		defer r.Close()
		tmp, err := os.CreateTemp(dir, ".tmp-cve-*")
		if err != nil {
			return nil, err
		}
		n, err := io.Copy(tmp, io.LimitReader(r, maxCVEInner+1))
		if err == nil && n > maxCVEInner {
			err = errors.New("archive too large")
		}
		if err != nil {
			discard(tmp)
			return nil, err
		}
		return tmp, nil
	}
	return nil, errors.New("no archive inside the release asset")
}

type cveRecord struct {
	Meta struct {
		ID        string `json:"cveId"`
		Assigner  string `json:"assignerShortName"`
		State     string `json:"state"`
		Published string `json:"datePublished"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA struct {
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Affected []struct {
				Vendor    string   `json:"vendor"`
				Product   string   `json:"product"`
				Default   string   `json:"defaultStatus"`
				Platforms []string `json:"platforms"`
				Versions  []struct {
					Version         string `json:"version"`
					Status          string `json:"status"`
					LessThan        string `json:"lessThan"`
					LessThanOrEqual string `json:"lessThanOrEqual"`
				} `json:"versions"`
			} `json:"affected"`
			Metrics []struct {
				V31   *cveScore `json:"cvssV3_1"`
				V30   *cveScore `json:"cvssV3_0"`
				Other *struct {
					Content struct {
						Text any `json:"text"`
					} `json:"content"`
				} `json:"other"`
			} `json:"metrics"`
		} `json:"cna"`
	} `json:"containers"`
}

type cveScore struct {
	Score  float64 `json:"baseScore"`
	Vector string  `json:"vectorString"`
}

// cveProduct is the name lafke matches a CNA's product under, or "".
func cveProduct(assigner, vendor, product string) string {
	switch {
	case assigner == "apple" && product == "macOS":
		return "macos"
	case assigner == "openssl" && (product == "OpenSSL" || product == "OpenSSL Library"):
		return "openssl"
	case assigner == "PSF" && product == "CPython":
		return "python"
	case assigner == "php" && product == "PHP":
		return "php"
	case assigner == "GitHub_M" && vendor == "git" && product == "git":
		return "git"
	case assigner == "openjs" && vendor == "nodejs" && product == "node":
		return "node"
	}
	return ""
}

var (
	plainVersion = regexp.MustCompile(`^\d+(\.\d+)*([a-z]{1,2}|-?(a|b|rc|alpha|beta)\.?\d+)?$`)
	lineVersion  = regexp.MustCompile(`^(\d+(\.\d+)?)\.[*xX]$`)
	// Older records name the product in the version itself.
	macOSName = regexp.MustCompile(`^macOS [A-Z][A-Za-z ]*? (\d[\d.]*)$`)
	fixedIn   = regexp.MustCompile(`^Fixed in OpenSSL ([\w.\-]+) \(Affected ([\w.]+)-[\w.]+\)$`)
	lineBelow = regexp.MustCompile(`^(\d+\.\d+)\.[xX] (?:below|<) (\d[\d.]*)$`)
	// GitHub advisories write a range as one string, such as ">= 2.47.0, < 2.47.2".
	rangeExpr = regexp.MustCompile(`^(?:>=\s*([\w.\-]+)\s*,\s*)?(<=|<|=)\s*([\w.\-]+)$`)
	// Apple names a Rapid Security Response after the version it applies to.
	rapidResponse = regexp.MustCompile(`^([\d.]+) \([a-z]\)$`)
)

// records turns one CVE record into version ranges, counting the entries whose version
// is written in a way lafke does not read, which are never guessed at.
func (c cveRecord) records() ([]Record, int) {
	if c.Meta.State != "PUBLISHED" {
		return nil, 0
	}
	base := Record{ID: c.Meta.ID, Published: c.Meta.Published}
	if len(base.Published) > 10 {
		base.Published = base.Published[:10]
	}
	for _, m := range c.Containers.CNA.Metrics {
		for _, s := range []*cveScore{m.V31, m.V30} {
			if s != nil && base.CVSS == 0 {
				base.CVSS, base.Vector = s.Score, s.Vector
			}
		}
		if m.Other != nil {
			if text, ok := m.Other.Content.Text.(string); ok {
				base.Severity = severityName(text)
			}
		}
	}
	var out []Record
	skipped := 0
	since := ""
	for _, d := range c.Containers.CNA.Descriptions {
		if strings.HasPrefix(d.Lang, "en") {
			since = introducedBy(d.Value)
		}
	}
	for _, a := range c.Containers.CNA.Affected {
		name := cveProduct(c.Meta.Assigner, a.Vendor, a.Product)
		if name == "" {
			continue
		}
		product := base
		product.Package, product.Default = name, a.Default == "affected"
		if len(a.Platforms) == 1 && strings.EqualFold(a.Platforms[0], "windows") {
			product.OS = "windows"
		}
		for _, v := range a.Versions {
			if v.Status != "affected" {
				continue
			}
			rec := product
			if m := macOSName.FindStringSubmatch(v.LessThan); name == "macos" && m != nil {
				v.LessThan = m[1]
			}
			if m := fixedIn.FindStringSubmatch(v.Version); name == "openssl" && m != nil {
				v.Version, v.LessThan = m[2], m[1]
			}
			if m := lineBelow.FindStringSubmatch(v.Version); name == "php" && m != nil {
				v.Version, v.LessThan = m[1]+".0", m[2]
			}
			switch {
			case v.LessThan != "":
				rec.Status, rec.Fixed = Fixed, v.LessThan
				if m := rapidResponse.FindStringSubmatch(v.LessThan); m != nil {
					rec.Fixed, rec.Note = m[1], "fixed by a Rapid Security Response, which the version number does not show"
				}
				rec.Introduced = v.Version
			case v.LessThanOrEqual != "":
				rec.Status, rec.Introduced, rec.LastAffected = Open, v.Version, v.LessThanOrEqual
			default:
				m := rangeExpr.FindStringSubmatch(strings.TrimSpace(v.Version))
				if m == nil {
					skipped++
					continue
				}
				rec.Status, rec.Introduced = Open, m[1]
				switch m[2] {
				case "<":
					rec.Status, rec.Fixed = Fixed, m[3]
				case "<=":
					rec.LastAffected = m[3]
				default:
					rec.Introduced, rec.LastAffected = m[3], m[3]
				}
			}
			if line := lineVersion.FindStringSubmatch(rec.Introduced); line != nil {
				rec.Introduced = line[1] + ".0"
			}
			if rec.Introduced == "0" || rec.Introduced == "unspecified" {
				rec.Introduced = ""
			}
			readable := func(s string) bool { return s == "" || plainVersion.MatchString(s) }
			if !readable(rec.Introduced) || !readable(rec.Fixed) || !readable(rec.LastAffected) {
				skipped++
				continue
			}
			out = append(out, split(rec, since)...)
		}
	}
	return out, skipped
}

// featureSince finds a description saying that what is affected exists from a release
// on, such as "(3.14+)" or "Python 3.15 and later".
var featureSince = regexp.MustCompile(`(?:\(|\b(?:C?Python|PHP|OpenSSL|[Gg]it) )(\d+\.\d+)(?:\+| and (?:later|newer|above))`)

// introducedBy is the earliest release a description says has the affected feature.
func introducedBy(description string) string {
	since := ""
	for _, m := range featureSince.FindAllStringSubmatch(description, -1) {
		if since == "" || lowerRelease(m[1], since) {
			since = m[1]
		}
	}
	return since
}

// lowerRelease orders two major.minor releases.
func lowerRelease(a, b string) bool {
	number := func(v string) int {
		major, rest, _ := strings.Cut(v, ".")
		minor, _, _ := strings.Cut(rest, ".")
		x, _ := strconv.Atoi(major)
		y, _ := strconv.Atoi(minor)
		return x*1000 + y
	}
	return number(a) < number(b)
}

// split handles a record whose structured range has no lower bound while its own
// description says the affected feature is newer. Neither is taken as the truth: the
// releases before the feature are reported as undetermined.
func split(r Record, since string) []Record {
	end := cmp.Or(r.Fixed, r.LastAffected)
	if since == "" || r.Package == "macos" || r.Introduced != "" || end == "" || lowerRelease(end, since) {
		return []Record{r}
	}
	before := r
	before.Status, before.Fixed, before.LastAffected = Unknown, since, ""
	before.Note = "the CVE record's version range starts at 0, but its description names features of " + since + " and later"
	r.Introduced = since
	return []Record{before, r}
}
