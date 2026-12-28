// Command hosteval measures how accurately lafke host matches advisories.
//
// The labelled cases in cases.json were written from the vendor pages each one names.
//
//	go run ./scripts/hosteval                  # cases against the records they carry
//	go run ./scripts/hosteval -db <dir>        # the same cases against a downloaded database
//	go run ./scripts/hosteval -report host.json -tracker tracker.json
//
// The last form compares a lafke host report of this Debian system with an independent
// reading of the Debian security tracker, ordering versions with dpkg.
//
// independent.json holds cases labelled from feeds lafke does not match against: the
// Red Hat Security Data API (CC BY 4.0, Red Hat) and Ubuntu's CVE API (CC BY-SA 4.0,
// Canonical). With -tracker, Debian cases are derived from it as well.
//
//	go run ./scripts/hosteval -independent scripts/hosteval/independent.json -db <dir> -tracker tracker.json
//	go run ./scripts/hosteval -collect <file>    # collect anew
//
// heldout.json is a second set, described in heldout.go, measured the same way:
//
//	go run ./scripts/hosteval -independent scripts/hosteval/heldout.json -db <dir>
package main

import (
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/lafke/lafke/internal/host/advisory"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/matcher"
)

//go:embed cases.json
var casesJSON []byte

type testCase struct {
	Name       string                       `json:"name"`
	Source     string                       `json:"source"`
	OS         inventory.OS                 `json:"os"`
	Components []inventory.Component        `json:"components"`
	CVE        string                       `json:"cve"`
	Want       string                       `json:"want"`
	Data       map[string][]advisory.Record `json:"data"`
	// Releases are the macOS releases the case takes as published.
	Releases []advisory.Release `json:"releases,omitempty"`
}

const (
	vulnerable = "vulnerable"
	fixed      = "fixed"
	unknown    = "unknown"
)

func loadCases() ([]testCase, error) {
	var cases []testCase
	return cases, json.Unmarshal(casesJSON, &cases)
}

func main() {
	db := flag.String("db", "", "match against this downloaded database instead of the cases' records")
	report := flag.String("report", "", "a lafke host --format json report of this Debian system")
	tracker := flag.String("tracker", "", "the Debian security tracker's JSON export")
	out := flag.String("collect", "", "write independent cases to this file, from the vendors' APIs and -tracker")
	cases := flag.String("independent", "", "measure these independent cases against -db")
	held := flag.String("collect-heldout", "", "write held-out cases to this file, from other publications")
	unseen := flag.String("collect-fresh", "", "write cases the sets in scripts/hosteval do not hold to this file")
	verbose := flag.Bool("v", false, "list every independent case that differs")
	flag.Parse()
	var err error
	switch {
	case *out != "":
		err = collect(*out)
	case *held != "":
		err = collectHeldOut(*held)
	case *unseen != "":
		err = collectFresh(*unseen, "scripts/hosteval/independent.json", "scripts/hosteval/heldout.json")
	case *cases != "":
		err = independent(os.Stdout, *cases, *db, *tracker, *verbose)
	case *report != "" || *tracker != "":
		err = differential(os.Stdout, *report, *tracker)
	default:
		err = evaluate(os.Stdout, *db)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "hosteval:", err)
		os.Exit(1)
	}
}

// score counts outcomes. An unknown answer is neither a hit nor a miss.
type score struct {
	tp, fp, tn, fn, unknown, total int
	wrong                          []string
	// held lists cases lafke no longer answers because it does not use their source.
	// Their labels stand, and they count as unknown.
	held []string
}

// heldCase reports a case whose records come from a source lafke does not use.
func heldCase(c testCase) bool {
	for id := range c.Data {
		if advisory.Policy(id).Use == advisory.Held {
			return true
		}
	}
	return false
}

func (s *score) add(name, want, got string) {
	s.total++
	switch {
	case got == unknown:
		s.unknown++
	case got == vulnerable && want == vulnerable:
		s.tp++
	case got == vulnerable:
		s.fp++
	case want == vulnerable:
		s.fn++
	default:
		s.tn++
	}
	if got != want {
		s.wrong = append(s.wrong, fmt.Sprintf("%s: want %s, got %s", name, want, got))
	}
}

func ratio(a, b int) string {
	if b == 0 {
		return "n/a"
	}
	return fmt.Sprintf("%.4f", float64(a)/float64(b))
}

func (s score) print(w io.Writer) {
	fmt.Fprintf(w, "total %d  TP %d  FP %d  TN %d  FN %d  unknown %d\n", s.total, s.tp, s.fp, s.tn, s.fn, s.unknown)
	fmt.Fprintf(w, "precision %s  recall %s  F1 %s  unknown rate %s\n",
		ratio(s.tp, s.tp+s.fp), ratio(s.tp, s.tp+s.fn), ratio(2*s.tp, 2*s.tp+s.fp+s.fn), ratio(s.unknown, s.total))
	for _, line := range s.held {
		fmt.Fprintln(w, "  not covered", line)
	}
	for _, line := range s.wrong {
		fmt.Fprintln(w, "  mismatch", line)
	}
}

// verdict matches one case and reduces the result to what it says about the case's CVE.
func verdict(c testCase, load matcher.Loader, now time.Time) string {
	r := matcher.Match(inventory.Inventory{OS: c.OS, Components: c.Components}, load, now)
	for _, f := range r.Findings {
		// Only a finding that states the component is affected counts as vulnerable.
		if f.ID == "known-vulnerability:"+c.CVE {
			return vulnerable
		}
		if f.Advisory != nil && slices.Contains(f.Advisory.IDs, c.CVE) {
			if f.Advisory.Status == advisory.Fixed || f.Advisory.Status == advisory.Open {
				return vulnerable
			}
			return unknown
		}
		if f.ID == "host:undetermined:"+c.CVE {
			return unknown
		}
	}
	for _, check := range r.Checks {
		// Not finding a CVE means nothing when the component was not evaluated.
		kernelOnly := check.Name == "vulnerabilities:kernel"
		if check.Status == inventory.StatusFailed || strings.HasPrefix(check.Name, "vulnerabilities:") && !kernelOnly {
			return unknown
		}
	}
	return fixed
}

func evaluate(w io.Writer, db string) error {
	cases, err := loadCases()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	var result score
	skipped := 0
	start := time.Now()
	cache := map[string]advisory.Dataset{}
	for _, c := range cases {
		load := func(id string, _ func(string) bool) (advisory.Dataset, error) {
			records, ok := c.Data[id]
			if !ok {
				return advisory.Dataset{}, advisory.ErrMissing
			}
			return advisory.Dataset{ID: id, FetchedAt: now, Records: records, Releases: c.Releases}, nil
		}
		if db != "" {
			// A case about missing data says nothing about a real database, and one
			// whose dataset was not downloaded cannot be measured.
			if len(c.Data) == 0 {
				skipped++
				continue
			}
			missing := false
			for id := range c.Data {
				if _, ok := cache[id]; !ok {
					d, err := (advisory.Store{Dir: db}).Load(id)
					if err != nil {
						missing = true
						continue
					}
					cache[id] = d
				}
			}
			if missing {
				skipped++
				continue
			}
			load = func(id string, _ func(string) bool) (advisory.Dataset, error) {
				if d, ok := cache[id]; ok {
					return d, nil
				}
				return advisory.Dataset{}, advisory.ErrMissing
			}
		}
		got := verdict(c, load, now)
		if got == unknown && c.Want != unknown && heldCase(c) {
			result.total++
			result.unknown++
			result.held = append(result.held, fmt.Sprintf("%s: labelled %s, its source is held", c.Name, c.Want))
			continue
		}
		result.add(c.Name, c.Want, got)
	}
	result.print(w)
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	fmt.Fprintf(w, "skipped %d  time %s  memory obtained from the system %d MiB\n",
		skipped, time.Since(start).Round(time.Millisecond), mem.Sys>>20)
	if len(result.wrong) > 0 {
		return fmt.Errorf("%d cases differ from their label", len(result.wrong))
	}
	if result.total == 0 {
		return fmt.Errorf("no case could be measured")
	}
	return nil
}
