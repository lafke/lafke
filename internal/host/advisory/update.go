package advisory

import (
	"context"
	"slices"
)

// Result is what happened to one dataset during an update.
type Result struct {
	ID      string
	Entries int
	Err     error
}

// Update downloads the datasets into the store. A dataset that fails keeps its previous
// copy, and the others are still downloaded.
func Update(ctx context.Context, f *Fetcher, s Store, ids []string, report func(Result)) []Result {
	var results []Result
	f.Previous = func(id string) (Dataset, bool) {
		d, err := s.Load(id)
		return d, err == nil
	}
	wanted := map[string]bool{}
	// NVD needs the CVEs of the others, so it goes last whatever order was asked.
	ids = slices.Clone(ids)
	slices.SortStableFunc(ids, func(a, b string) int {
		switch {
		case a == "nvd":
			return 1
		case b == "nvd":
			return -1
		}
		return 0
	})
	for _, id := range ids {
		r := Result{ID: id}
		if id == "nvd" {
			// A dataset not downloaded now still names CVEs a scan will report.
			for _, other := range s.List() {
				if other != "nvd" && !slices.Contains(ids, other) {
					if d, err := s.Load(other); err == nil {
						CVEs(d, wanted)
					}
				}
			}
		}
		d, err := f.Fetch(ctx, id, wanted)
		if err == nil {
			err = s.Save(d)
		} else if old, oerr := s.Load(id); oerr == nil {
			CVEs(old, wanted)
		}
		r.Err = err
		if err == nil {
			r.Entries = d.Len()
			CVEs(d, wanted)
		}
		results = append(results, r)
		if report != nil {
			report(r)
		}
	}
	return results
}
