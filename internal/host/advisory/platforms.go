package advisory

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	msrcURL    = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
	msrcPrefix = "https://api.msrc.microsoft.com/"
	msrcMonths = 12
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
