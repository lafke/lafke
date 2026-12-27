package advisory

import (
	"context"
	"fmt"
	"html"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	msrcURL       = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
	msrcPrefix    = "https://api.msrc.microsoft.com/"
	appleURL      = "https://support.apple.com/en-us/100100"
	applePrefix   = "https://support.apple.com/"
	msrcMonths    = 12
	appleMonths   = 18
	maxApplePages = 80
)

// msrc reads Microsoft's monthly security update documents. Updates are cumulative, so
// each record holds the first build of a product that contains a fix.
func (f *Fetcher) msrc(ctx context.Context, d *Dataset) error {
	d.URL = msrcURL
	var index struct {
		Value []struct {
			ID      string    `json:"ID"`
			Initial time.Time `json:"InitialReleaseDate"`
			URL     string    `json:"CvrfUrl"`
		} `json:"value"`
	}
	if err := f.json(ctx, msrcURL, &index); err != nil {
		return err
	}
	since := f.Now().AddDate(0, -msrcMonths, 0)
	seen := map[[3]string]bool{}
	oldest := f.Now()
	for _, month := range index.Value {
		if month.Initial.Before(since) {
			continue
		}
		if !strings.HasPrefix(month.URL, msrcPrefix) {
			return fmt.Errorf("unexpected document %q", month.URL)
		}
		if month.Initial.Before(oldest) {
			oldest = month.Initial
		}
		if err := f.msrcMonth(ctx, d, month.URL, seen); err != nil {
			return err
		}
	}
	d.Window = fmt.Sprintf("covers Windows security updates released since %s; older ones are not evaluated", oldest.Format("2006-01-02"))
	return nil
}

func (f *Fetcher) msrcMonth(ctx context.Context, d *Dataset, url string, seen map[[3]string]bool) error {
	type value struct {
		Value string `json:"Value"`
	}
	var doc struct {
		ProductTree struct {
			Products []struct {
				ID   string `json:"ProductID"`
				Name string `json:"Value"`
			} `json:"FullProductName"`
		} `json:"ProductTree"`
		Vulnerability []struct {
			CVE     string `json:"CVE"`
			Threats []struct {
				Type        int      `json:"Type"`
				Description value    `json:"Description"`
				ProductID   []string `json:"ProductID"`
			} `json:"Threats"`
			Scores []struct {
				Base      float64  `json:"BaseScore"`
				Vector    string   `json:"Vector"`
				ProductID []string `json:"ProductID"`
			} `json:"CVSSScoreSets"`
			Remediations []struct {
				Type        int      `json:"Type"`
				Description value    `json:"Description"`
				FixedBuild  string   `json:"FixedBuild"`
				ProductID   []string `json:"ProductID"`
			} `json:"Remediations"`
		} `json:"Vulnerability"`
	}
	if err := f.json(ctx, url, &doc); err != nil {
		return err
	}
	products := map[string]string{}
	for _, p := range doc.ProductTree.Products {
		name := strings.ToLower(p.Name)
		if strings.HasPrefix(name, "windows 1") || strings.HasPrefix(name, "windows server") {
			products[p.ID] = name
		}
	}
	for _, v := range doc.Vulnerability {
		for _, rem := range v.Remediations {
			const vendorFix = 2
			if rem.Type != vendorFix || !strings.HasPrefix(rem.FixedBuild, "10.0.") {
				continue
			}
			for _, id := range rem.ProductID {
				name, ok := products[id]
				key := [3]string{name, v.CVE, rem.FixedBuild}
				if !ok || seen[key] {
					continue
				}
				seen[key] = true
				rec := Record{Package: name, ID: v.CVE, Fixed: rem.FixedBuild, Status: Fixed}
				if rem.Description.Value != "" {
					rec.Note = "KB" + rem.Description.Value
				}
				for _, t := range v.Threats {
					const severityThreat = 3
					if t.Type == severityThreat && slices.Contains(t.ProductID, id) {
						rec.Severity = severityName(t.Description.Value)
					}
				}
				for _, s := range v.Scores {
					if slices.Contains(s.ProductID, id) {
						rec.CVSS, rec.Vector = s.Base, s.Vector
					}
				}
				d.Records = append(d.Records, rec)
			}
		}
	}
	return nil
}

var (
	tableRow   = regexp.MustCompile(`(?s)<tr[^>]*>(.*?)</tr>`)
	tableCell  = regexp.MustCompile(`(?s)<td[^>]*>(.*?)</td>`)
	anyTag     = regexp.MustCompile(`<[^>]*>`)
	link       = regexp.MustCompile(`href="([^"]+)"`)
	macRelease = regexp.MustCompile(`^macOS [A-Z][A-Za-z ]*? (\d+(?:\.\d+){0,2})`)
	cveID      = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
)

func text(s string) string {
	s = html.UnescapeString(anyTag.ReplaceAllString(s, " "))
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\u00a0", " ")), " ")
}

// apple reads the macOS rows of Apple's security releases table and the CVEs on each
// release's page. Apple publishes no machine-readable feed.
func (f *Fetcher) apple(ctx context.Context, d *Dataset) error {
	d.URL = appleURL
	page := func(url string) (string, error) {
		var raw []byte
		err := f.reading(ctx, url, func(r io.Reader) (err error) {
			raw, err = io.ReadAll(io.LimitReader(r, maxEntry))
			return err
		})
		return string(raw), err
	}
	index, err := page(appleURL)
	if err != nil {
		return err
	}
	since := f.Now().AddDate(0, -appleMonths, 0)
	d.Window = fmt.Sprintf("covers macOS security releases since %s; older ones are not evaluated", since.Format("2006-01-02"))
	pages := 0
	for _, row := range tableRow.FindAllStringSubmatch(index, -1) {
		cells := tableCell.FindAllStringSubmatch(row[1], -1)
		if len(cells) < 3 {
			continue
		}
		m := macRelease.FindStringSubmatch(text(cells[0][1]))
		if m == nil {
			continue
		}
		date, err := time.Parse("2 Jan 2006", text(cells[len(cells)-1][1]))
		if err != nil {
			return fmt.Errorf("unreadable release date for macOS %s", m[1])
		}
		if date.Before(since) {
			continue
		}
		rel := Release{Version: m[1], Date: date.Format("2006-01-02")}
		if h := link.FindStringSubmatch(cells[0][1]); h != nil {
			rel.URL = h[1]
			if strings.HasPrefix(rel.URL, "/") {
				rel.URL = applePrefix + rel.URL[1:]
			}
			if !strings.HasPrefix(rel.URL, applePrefix) {
				return fmt.Errorf("unexpected release page %q", rel.URL)
			}
			if pages++; pages > maxApplePages {
				return fmt.Errorf("more than %d release pages", maxApplePages)
			}
			body, err := page(rel.URL)
			if err != nil {
				// The release still counts as published; only its CVE list is unknown.
				d.Gaps = append(d.Gaps, "the CVEs of macOS "+rel.Version+" could not be read")
				if len(d.Gaps) > 3 {
					return err
				}
				d.Releases = append(d.Releases, rel)
				continue
			}
			major, _, _ := strings.Cut(rel.Version, ".")
			ids := cveID.FindAllString(body, -1)
			slices.Sort(ids)
			for _, id := range slices.Compact(ids) {
				d.Records = append(d.Records, Record{Package: "macos", ID: id, Introduced: major + ".0", Fixed: rel.Version, Status: Fixed})
			}
		}
		d.Releases = append(d.Releases, rel)
	}
	if len(d.Releases) == 0 {
		return fmt.Errorf("no macOS releases found; the page layout may have changed")
	}
	return nil
}
