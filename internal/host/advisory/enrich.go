package advisory

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/lafke/lafke/internal/exploit"
)

const (
	eolURL  = "https://endoflife.date/api/"
	epssURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	nvdURL  = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-%d.json.gz"
)

// Products are the endoflife.date names support dates are read for.
var Products = []string{"debian", "ubuntu", "alpine", "almalinux", "rocky-linux", "rhel", "opensuse", "macos", "nodejs", "python", "go", "ruby", "php"}

func (f *Fetcher) eol(ctx context.Context, d *Dataset) error {
	d.URL = eolURL
	d.Cycles = map[string][]Cycle{}
	for _, product := range Products {
		var rows []struct {
			Cycle    string          `json:"cycle"`
			Codename string          `json:"codename"`
			EOL      json.RawMessage `json:"eol"`
		}
		if err := f.json(ctx, eolURL+product+".json", &rows); err != nil {
			return err
		}
		for _, row := range rows {
			c := Cycle{Cycle: row.Cycle, Codename: row.Codename}
			// eol is a date, or false while supported, or true when the date is unknown.
			switch raw := string(row.EOL); {
			case raw == "true":
				c.EOL = "1970-01-01"
			case strings.HasPrefix(raw, `"`):
				c.EOL = strings.Trim(raw, `"`)
			}
			d.Cycles[product] = append(d.Cycles[product], c)
		}
	}
	return nil
}

func (f *Fetcher) kev(ctx context.Context, d *Dataset) error {
	d.URL = exploit.DefaultKEVURL
	var doc struct {
		Vulnerabilities []struct {
			CVE string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := f.json(ctx, d.URL, &doc); err != nil {
		return err
	}
	for _, v := range doc.Vulnerabilities {
		d.KEV = append(d.KEV, strings.ToUpper(strings.TrimSpace(v.CVE)))
	}
	slices.Sort(d.KEV)
	return nil
}

// epss reads the whole daily score file, so which CVEs matter here stays local.
func (f *Fetcher) epss(ctx context.Context, d *Dataset) error {
	d.URL = epssURL
	d.EPSS = map[string]float64{}
	return f.reading(ctx, epssURL, func(r io.Reader) error {
		c := csv.NewReader(r)
		c.Comment, c.ReuseRecord = '#', true
		for {
			row, err := c.Read()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
			if len(row) < 2 || !strings.HasPrefix(row[0], "CVE-") {
				continue
			}
			score, err := strconv.ParseFloat(row[1], 64)
			if err == nil && score >= 0 && score <= 1 {
				d.EPSS[strings.Clone(row[0])] = score
			}
		}
	})
}

// nvd reads CVSS scores from NVD's yearly feeds for the wanted CVEs only.
func (f *Fetcher) nvd(ctx context.Context, d *Dataset, wanted map[string]bool) error {
	d.URL = "https://nvd.nist.gov/feeds/json/cve/2.0/"
	d.Window = "CVSS scores only; this product uses data from the NVD but is not endorsed or certified by the NVD"
	years := map[int]bool{}
	for id := range wanted {
		if parts := strings.Split(id, "-"); len(parts) == 3 {
			if y, err := strconv.Atoi(parts[1]); err == nil {
				// The 2002 feed also holds everything older.
				years[min(max(y, 2002), f.Now().Year())] = true
			}
		}
	}
	d.Scores = map[string]Score{}
	ordered := make([]int, 0, len(years))
	for y := range years {
		ordered = append(ordered, y)
	}
	slices.Sort(ordered)
	for _, year := range ordered {
		err := f.reading(ctx, fmt.Sprintf(nvdURL, year), func(r io.Reader) error { return nvdFeed(r, wanted, d.Scores) })
		if err != nil {
			return err
		}
	}
	return nil
}

type nvdMetric struct {
	Type string `json:"type"`
	Data struct {
		Score  float64 `json:"baseScore"`
		Vector string  `json:"vectorString"`
	} `json:"cvssData"`
}

func nvdFeed(r io.Reader, wanted map[string]bool, out map[string]Score) error {
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return errors.New("not an NVD feed")
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		if key != "vulnerabilities" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return err
			}
			continue
		}
		if t, err := dec.Token(); err != nil || t != json.Delim('[') {
			return errors.New("not an NVD feed")
		}
		for dec.More() {
			var item struct {
				CVE struct {
					ID      string `json:"id"`
					Metrics struct {
						V31 []nvdMetric `json:"cvssMetricV31"`
						V30 []nvdMetric `json:"cvssMetricV30"`
						V40 []nvdMetric `json:"cvssMetricV40"`
					} `json:"metrics"`
				} `json:"cve"`
			}
			if err := dec.Decode(&item); err != nil {
				return err
			}
			if !wanted[item.CVE.ID] {
				continue
			}
			m := item.CVE.Metrics
			for _, list := range [][]nvdMetric{m.V31, m.V30, m.V40} {
				if len(list) == 0 {
					continue
				}
				// NVD's own rating is the primary one.
				best := list[0]
				for _, x := range list {
					if x.Type == "Primary" {
						best = x
					}
				}
				out[item.CVE.ID] = Score{CVSS: best.Data.Score, Vector: best.Data.Vector}
				break
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}
