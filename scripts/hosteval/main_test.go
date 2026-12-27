package main

import (
	"io"
	"testing"
)

func TestCases(t *testing.T) {
	cases, err := loadCases()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, c := range cases {
		if seen[c.Name] || c.Source == "" || c.CVE == "" {
			t.Errorf("case %q needs a unique name, a source and a CVE", c.Name)
		}
		seen[c.Name] = true
		if c.Want != vulnerable && c.Want != fixed && c.Want != unknown {
			t.Errorf("case %q: want %q", c.Name, c.Want)
		}
	}
	if err := evaluate(io.Discard, ""); err != nil {
		t.Fatal(err)
	}
}

func TestScore(t *testing.T) {
	var s score
	s.add("a", vulnerable, vulnerable)
	s.add("b", fixed, vulnerable)
	s.add("c", vulnerable, fixed)
	s.add("d", fixed, fixed)
	s.add("e", unknown, unknown)
	if s.tp != 1 || s.fp != 1 || s.fn != 1 || s.tn != 1 || s.unknown != 1 || len(s.wrong) != 2 {
		t.Fatalf("%+v", s)
	}
}
