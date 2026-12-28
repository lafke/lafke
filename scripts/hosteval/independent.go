package main

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/lafke/lafke/internal/host/advisory"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/matcher"
)

type areaScore struct {
	score
	// The vendor itself has not decided these.
	undecided, answered int
}

// independent measures the frozen independent cases against a downloaded database.
func independent(w io.Writer, path, db, tracker string, verbose bool) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var cases []independentCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		return err
	}
	if tracker != "" {
		debian, err := collectDebian(tracker)
		if err != nil {
			return err
		}
		cases = append(cases, debian...)
	}
	cache := map[string]advisory.Dataset{}
	load := func(id string, _ func(string) bool) (advisory.Dataset, error) {
		if d, ok := cache[id]; ok {
			return d, nil
		}
		d, err := (advisory.Store{Dir: db}).Load(id)
		if err == nil {
			cache[id] = d
		}
		return d, err
	}
	var matchLoad matcher.Loader = load
	now := time.Now().UTC()
	areas := map[string]*areaScore{}
	for _, c := range cases {
		a := areas[c.Area]
		if a == nil {
			a = &areaScore{}
			areas[c.Area] = a
		}
		component := inventory.Component{Kind: inventory.KindPackage, Ecosystem: c.Ecosystem, Name: c.Package,
			Version: c.Version, Source: c.Package, SourceVersion: c.Version, Evidence: c.Ecosystem}
		if c.Ecosystem == "rpm" {
			component.BuildSource = c.Package
		}
		if strings.HasPrefix(c.Area, "lib ") {
			component.Kind = inventory.KindLibrary
		}
		got := verdict(testCase{OS: c.OS, Components: []inventory.Component{component}, CVE: c.CVE}, matchLoad, now)
		name := fmt.Sprintf("%s %s %s %s (%s)", c.OS.ID+" "+c.OS.Version, c.Package, c.CVE, c.Version, c.Basis)
		if c.Want == unknown {
			a.undecided++
			if got != unknown {
				a.answered++
				a.wrong = append(a.wrong, fmt.Sprintf("%s: vendor undecided, got %s", name, got))
			}
			continue
		}
		a.add(name, c.Want, got)
	}
	var sum areaScore
	for _, name := range slices.Sorted(maps.Keys(areas)) {
		a := areas[name]
		a.line(w, name)
		sum.tp, sum.fp, sum.tn, sum.fn = sum.tp+a.tp, sum.fp+a.fp, sum.tn+a.tn, sum.fn+a.fn
		sum.unknown, sum.total = sum.unknown+a.unknown, sum.total+a.total
		sum.undecided, sum.answered = sum.undecided+a.undecided, sum.answered+a.answered
		if verbose {
			for _, line := range a.wrong {
				fmt.Fprintln(w, "  ", line)
			}
		}
	}
	sum.line(w, "all")
	return nil
}

func (a *areaScore) line(w io.Writer, name string) {
	fmt.Fprintf(w, "%-20s n %d TP %d FP %d TN %d FN %d unknown %d | precision %s recall %s F1 %s FPR %s coverage %s | vendor undecided %d, answered anyway %d\n",
		name, a.total, a.tp, a.fp, a.tn, a.fn, a.unknown, ratio(a.tp, a.tp+a.fp), ratio(a.tp, a.tp+a.fn), ratio(2*a.tp, 2*a.tp+a.fp+a.fn),
		ratio(a.fp, a.fp+a.tn), ratio(a.total-a.unknown, a.total), a.undecided, a.answered)
}
