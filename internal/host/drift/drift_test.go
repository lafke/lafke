package drift_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/drift"
)

func vuln(id, component, version string) finding.Finding {
	return finding.Finding{ID: "known-vulnerability:" + id, Severity: finding.SeverityHigh, Title: "Known vulnerability",
		Subject:  "host:deb:" + component + "@" + version,
		Advisory: &finding.Advisory{IDs: []string{id}, Component: component, Installed: version, Source: "https://example.test/deb"}}
}

func snapshot(checks []finding.Check, data bool, components map[string]string, findings ...finding.Finding) drift.Snapshot {
	r := finding.New("host", findings)
	r.Scan = &finding.Scan{Status: finding.ScanStatus(checks), Checks: checks}
	if data {
		r.Scan.Data = []finding.DataSource{{ID: "debian:trixie", URL: "https://example.test/deb"}}
	}
	s := drift.Snapshot{Version: 1, TakenAt: "2026-12-01T00:00:00Z", Report: r}
	for name, version := range components {
		s.Components = append(s.Components, drift.Component{Ecosystem: "deb", Name: name, Version: version})
	}
	return s
}

var listed = []finding.Check{{Name: "dpkg", Status: finding.CheckComplete}}

func TestCompare(t *testing.T) {
	old := snapshot(listed, true, map[string]string{"updated": "1", "gone": "1", "same": "1"},
		vuln("CVE-1", "updated", "1"), vuln("CVE-2", "gone", "1"), vuln("CVE-3", "same", "1"),
		finding.Finding{ID: "host:config:ssh-root", Subject: "host:config:ssh", Title: "x", Severity: finding.SeverityLow})
	current := snapshot(listed, true, map[string]string{"updated": "2", "same": "1", "added": "1"},
		vuln("CVE-4", "added", "1"), vuln("CVE-5", "same", "1"), vuln("CVE-6", "updated", "2"))

	d := drift.Compare(old, current)
	gone := map[string]string{}
	for _, g := range d.Gone {
		gone[g.Finding.ID] = g.State
	}
	for id, want := range map[string]string{
		"known-vulnerability:CVE-1": drift.Fixed, "known-vulnerability:CVE-2": drift.Removed,
		"known-vulnerability:CVE-3": drift.Withdrawn, "host:config:ssh-root": drift.Resolved,
	} {
		if gone[id] != want {
			t.Errorf("%s: %s, want %s", id, gone[id], want)
		}
	}
	causes := map[string]string{}
	for _, a := range d.New {
		causes[a.Finding.Advisory.IDs[0]] = a.Cause
	}
	for id, want := range map[string]string{"CVE-4": "installed", "CVE-5": "advisory", "CVE-6": "updated"} {
		if causes[id] != want {
			t.Errorf("%s: %s, want %s", id, causes[id], want)
		}
	}
	if len(d.Packages) != 3 {
		t.Errorf("packages %+v", d.Packages)
	}
}

// What a scan could not look at is never called fixed or removed.
func TestCompareWithoutEvidence(t *testing.T) {
	old := snapshot(listed, true, map[string]string{"a": "1"}, vuln("CVE-1", "a", "1"))
	for name, current := range map[string]drift.Snapshot{
		"no data":       snapshot(listed, false, map[string]string{"a": "1"}),
		"unreadable db": snapshot([]finding.Check{{Name: "dpkg", Status: finding.CheckFailed}}, true, nil),
		"no inventory":  snapshot(nil, true, nil),
	} {
		d := drift.Compare(old, current)
		if len(d.Gone) != 1 || d.Gone[0].State != drift.Unverified {
			t.Errorf("%s: %+v", name, d.Gone)
		}
		if name != "no data" && len(d.Packages) != 0 {
			t.Errorf("%s: claims %+v", name, d.Packages)
		}
	}
}

func TestAdditionsAndRead(t *testing.T) {
	old := snapshot(listed, true, map[string]string{"a": "1"}, vuln("CVE-1", "a", "1"))
	worse := vuln("CVE-1", "a", "1")
	worse.Severity = finding.SeverityCritical
	gap := finding.Finding{ID: "host:scan-incomplete", Severity: finding.SeverityHigh, Title: "x", Subject: "host:check:x"}
	current := finding.New("host", []finding.Finding{worse, vuln("CVE-9", "a", "1"), gap})
	var got []string
	for _, f := range drift.Additions(old, current).Findings {
		got = append(got, f.ID)
	}
	slices.Sort(got)
	if want := []string{"host:scan-incomplete", "known-vulnerability:CVE-1", "known-vulnerability:CVE-9"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	if got := drift.Additions(old, finding.New("host", []finding.Finding{vuln("CVE-1", "a", "1")})); len(got.Findings) != 0 {
		t.Errorf("unchanged finding reported: %+v", got.Findings)
	}

	raw, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := drift.Read(bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"{}", `{"version":1,"report":{"tool":"sast","findings":[]}}`, "not json"} {
		if _, err := drift.Read(bytes.NewReader([]byte(bad))); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
