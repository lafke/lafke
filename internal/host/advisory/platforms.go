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
	msrcMonths = 36
)

// msrc reads Microsoft's monthly security update documents. Updates are cumulative, so
// each record holds the first build of a product that contains a fix.
//
// A month whose revision date has not changed is taken from the stored copy. A revised
// month is read again, so corrected and withdrawn entries do not linger.
func (f *Fetcher) msrc(ctx context.Context, d *Dataset, all bool) error {
	d.URL = msrcURL
	var index struct {
		Value []struct {
			ID      string    `json:"ID"`
			Initial time.Time `json:"InitialReleaseDate"`
			Current time.Time `json:"CurrentReleaseDate"`
			URL     string    `json:"CvrfUrl"`
		} `json:"value"`
	}
	if err := f.json(ctx, msrcURL, &index); err != nil {
		return err
	}
	since := f.Now().AddDate(0, -msrcMonths, 0)
	var previous Dataset
	if f.Previous != nil {
		previous, _ = f.Previous("msrc")
	}
	stored := map[string][]Record{}
	for _, r := range previous.Records {
		stored[r.Part] = append(stored[r.Part], r)
	}
	// Once the full history was asked for, a later update keeps it.
	all = all || previous.Parts["all"] != ""
	d.Parts = map[string]string{}
	if all {
		since, d.Parts["all"] = time.Time{}, "true"
	}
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
		revision := month.Current.UTC().Format(time.RFC3339)
		d.Parts[month.ID] = revision
		if !month.Current.IsZero() && previous.Parts[month.ID] == revision {
			d.Records = append(d.Records, stored[month.ID]...)
			continue
		}
		from := len(d.Records)
		if err := f.msrcMonth(ctx, d, month.URL, map[[3]string]bool{}); err != nil {
			return err
		}
		for i := from; i < len(d.Records); i++ {
			d.Records[i].Part = month.ID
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
