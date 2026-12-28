package advisory

import (
	"slices"
	"strings"
	"testing"
)

const suseSample = `<?xml version="1.0" encoding="UTF-8"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5">
<definitions>
<definition id="oval:org.opensuse.security:def:1" class="vulnerability">
 <metadata>
 <title>CVE-2026-1000</title>
 <advisory>
  <severity>Important</severity>
  <cve cvss3="8.6/CVSS:3.1/AV:N" href="https://example.test/">CVE-2026-1000 at SUSE</cve>
  <cve href="https://example.test/">CVE-2026-1000 at NVD</cve>
 </advisory>
 </metadata>
 <criteria operator="AND">
  <criterion comment="openSUSE Leap 16.0 is installed"/>
  <criteria operator="OR">
   <criteria operator="AND">
    <criterion comment="libfixed-1.2-1.1 is installed"/>
    <criterion comment="libfixed is signed with openSUSE key"/>
   </criteria>
   <criterion comment="bluez is affected"/>
   <criterion comment="kernel-source is affected"/>
   <criterion comment="zlib is not affected"/>
  </criteria>
 </criteria>
</definition>
</definitions>
<tests/>
</oval_definitions>`

func TestReadSUSEOVAL(t *testing.T) {
	records, err := readSUSEOVAL(strings.NewReader(suseSample))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range records {
		names = append(names, r.Package)
		if r.ID != "CVE-2026-1000" || r.Status != Open || r.Fixed != "" || r.Severity != "high" || r.CVSS != 8.6 {
			t.Errorf("record %+v", r)
		}
	}
	slices.Sort(names)
	want := []string{"src:bluez", "src:kernel-64kb", "src:kernel-default", "src:kernel-rt", "src:kernel-source"}
	if !slices.Equal(names, want) {
		t.Fatalf("got %v, want %v", names, want)
	}
	for name, damaged := range map[string]string{
		"cut short":      suseSample[:400],
		"no definitions": "<oval_definitions><definitions></definitions></oval_definitions>",
	} {
		if _, err := readSUSEOVAL(strings.NewReader(damaged)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
