package advisory

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"time"
)

// Result is what happened to one dataset during an update.
type Result struct {
	ID      string
	Entries int
	// Unchanged reports that the publisher still serves what the stored copy was
	// built from, so nothing was read again.
	Unchanged bool
	Elapsed   time.Duration
	Err       error
}

// A dataset that lost more than half of this many entries or more is taken to be a
// broken or rewound feed.
const shrinkFloor = 100

// updateMemory is what the update tries to stay under by collecting garbage sooner.
const updateMemory = 160 << 20

// Update downloads the datasets into the store. A dataset that fails keeps its previous
// copy, and the others are still downloaded. Only one process updates a store at a time.
func Update(ctx context.Context, f *Fetcher, s Store, ids []string, report func(Result)) []Result {
	var results []Result
	finish := func(r Result) {
		results = append(results, r)
		if report != nil {
			report(r)
		}
	}
	err := os.MkdirAll(s.Dir, 0o700)
	var unlock func()
	if err == nil {
		unlock, err = s.Lock()
	}
	if err != nil {
		for _, id := range ids {
			finish(Result{ID: id, Err: err})
		}
		return results
	}
	defer unlock()
	s.Sweep()
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(updateMemory))
	f.Dir, f.cache = s.Dir, map[string]cached{}
	defer f.close()

	f.Previous = func(id string) (Dataset, bool) {
		d, err := s.Load(id)
		return d, err == nil
	}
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
	scored := slices.Contains(ids, "nvd")
	wanted := map[string]bool{}
	// stored adds the CVEs of a copy that is not read from its source this time.
	stored := func(id string) {
		if !scored {
			return
		}
		if d, err := s.Load(id); err == nil {
			CVEs(d, wanted)
		}
	}
	for _, id := range ids {
		start := time.Now()
		if id == "nvd" {
			// A dataset not downloaded now still names CVEs a scan will report.
			for _, other := range s.List() {
				if other != "nvd" && !slices.Contains(ids, other) {
					stored(other)
				}
			}
		}
		r := Result{ID: id}
		r.Entries, r.Unchanged, r.Err = update(ctx, f, s, id, wanted, scored)
		if r.Err != nil || r.Unchanged {
			stored(id)
		}
		r.Elapsed = time.Since(start)
		finish(r)
	}
	return results
}

// reusable reports whether the stored copy may be kept when its inputs are unchanged.
// NVD's depends on what is wanted, and Microsoft's and Rocky's lists name no validator.
func reusable(id string) bool {
	kind, _, _ := strings.Cut(id, ":")
	return kind != "nvd" && kind != "msrc" && kind != "rocky" && kind != "npm-tools" && Policy(id).Use != Held
}

func update(ctx context.Context, f *Fetcher, s Store, id string, wanted map[string]bool, scored bool) (int, bool, error) {
	old, have := s.Current(id)
	if have && old.Parser == parserRevision && reusable(id) && f.unchanged(ctx, old.Inputs) {
		// The stored copy is still read once, so damage is found and repaired.
		if _, err := s.LoadPackages(id, func(string) bool { return false }); err == nil {
			return old.Entries, true, s.Touch(id, f.Now().UTC())
		}
	}
	sink, err := s.writer()
	if err != nil {
		return 0, false, err
	}
	defer sink.discard()
	if scored {
		sink.seen = func(r Record) { CVEs(Dataset{Records: []Record{r}}, wanted) }
	}
	f.sink = sink
	defer func() { f.sink = nil }()
	d, err := f.Fetch(ctx, id, wanted)
	if err != nil {
		return 0, false, err
	}
	for _, r := range d.Records {
		if scored {
			CVEs(Dataset{Records: []Record{r}}, wanted)
		}
	}
	entries := d.Len()
	if have && !f.AcceptShrink {
		if old.Entries >= shrinkFloor && entries < old.Entries/2 {
			return 0, false, fmt.Errorf("%w: from %d entries to %d", errShrunk, old.Entries, entries)
		}
		if url := rewound(old.Inputs, f.inputs); url != "" {
			return 0, false, fmt.Errorf("%w: %s", errRewound, url)
		}
	}
	return entries, false, s.save(d, f.inputs)
}

var (
	errShrunk  = errors.New("the source lost most of its entries, so the previous copy is kept (--accept-shrink takes it)")
	errRewound = errors.New("the source is older than the stored copy, so the previous copy is kept (--accept-shrink takes it)")
)

// rewound names an input that is now dated well before the copy already read.
func rewound(old, now []Input) string {
	for _, a := range old {
		was, err := http.ParseTime(a.Modified)
		if err != nil {
			continue
		}
		for _, b := range now {
			is, err := http.ParseTime(b.Modified)
			if err == nil && a.URL == b.URL && was.Sub(is) > 24*time.Hour {
				return b.URL
			}
		}
	}
	return ""
}
