package advisory_test

import (
	"testing"

	"github.com/lafke/lafke/internal/host/advisory"
)

// A range that starts at 0 and a description naming newer features contradict each
// other. Releases before the feature are neither affected nor safe.
func TestCVERangeThatContradictsItsDescription(t *testing.T) {
	entry := func(id, description, versions string) string {
		return `{"cveMetadata":{"cveId":"` + id + `","assignerShortName":"PSF","state":"PUBLISHED"},"containers":{"cna":{` +
			`"descriptions":[{"lang":"en","value":"` + description + `"}],"affected":[{"product":"CPython","versions":[` + versions + `]}]}}}`
	}
	const from0 = `{"version":"0","lessThan":"3.14.5","status":"affected"}`
	asset := "https://github.com/CVEProject/cvelistV5/releases/download/cve_x/2026-12-27_all_CVEs_at_midnight.zip.zip"
	d := fetch(t, "cve", map[string]string{
		"https://api.github.com/repos/CVEProject/cvelistV5/releases/latest": `{"tag_name":"cve_x","assets":[{"name":"2026-12-27_all_CVEs_at_midnight.zip.zip","browser_download_url":"` + asset + `"}]}`,
		asset: zipOf(t, map[string]string{"cves.zip": zipOf(t, map[string]string{
			"a.json": entry("CVE-2026-1", `The module (Python 3.15+) and introspection (3.14+) could be abused.`, from0),
			"b.json": entry("CVE-2026-2", `A parser flaw, also reachable from tarfile.`, from0),
			// A stated lower bound is taken as it is.
			"c.json": entry("CVE-2026-3", `Only the feature (3.14+).`, `{"version":"3.13.0","lessThan":"3.14.5","status":"affected"}`),
		})}),
	})
	got := record(d, "python", "CVE-2026-1")
	if len(got) != 2 || got[0].Status != advisory.Unknown || got[0].Fixed != "3.14" || got[0].Note == "" || got[1].Introduced != "3.14" || got[1].Fixed != "3.14.5" {
		t.Fatalf("%+v", got)
	}
	for _, id := range []string{"CVE-2026-2", "CVE-2026-3"} {
		if got := record(d, "python", id); len(got) != 1 || got[0].Status != advisory.Fixed {
			t.Fatalf("%s: %+v", id, got)
		}
	}
}
