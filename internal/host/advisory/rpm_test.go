package advisory_test

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/lafke/lafke/internal/host/advisory"
)

const (
	bucket  = "https://osv-vulnerabilities.storage.googleapis.com/"
	ovalURL = "https://security.access.redhat.com/data/oval/v2/RHEL9/rhel-9-including-unpatched.oval.xml.bz2"
	tracker = "https://errata.rockylinux.org/api/v3/tracker/cves?product=Rocky%20Linux%209&status=under_investigation&limit=100&page="
)

func errataZip(t *testing.T, ecosystem string) string {
	return zipOf(t, map[string]string{"a.json": `{"id":"A-1","upstream":["CVE-2026-9"],"affected":[{"package":{"name":"gzip","ecosystem":"` +
		ecosystem + `"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:1-2.el9"}]}]}]}`})
}

func oval(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("testdata/rhel-unpatched.oval.xml.bz2")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestRedHatUnfixed(t *testing.T) {
	d := fetch(t, "rhel:9", map[string]string{bucket + "Red%20Hat/all.zip": errataZip(t, "Red Hat:enterprise_linux:9::baseos"), ovalURL: oval(t)})
	r := one(t, d, "gzip", "CVE-2026-1")
	if r.Status != advisory.Open || r.Severity != "medium" || r.CVSS != 7.5 || !strings.Contains(r.Note, "deferred") {
		t.Fatalf("%+v", r)
	}
	if one(t, d, "tar", "CVE-2026-1").Status != advisory.Investigating {
		t.Fatal("under investigation is not affected")
	}
	one(t, d, "kernel-core", "CVE-2026-1")
	one(t, d, advisory.ModuleKey("npm", "20"), "CVE-2026-1")
	// The errata, gzip, tar, kernel-core and the module: no headers, no unread state.
	if len(d.Records) != 5 || len(d.Gaps) != 0 {
		t.Fatalf("%+v %v", d.Records, d.Gaps)
	}
}

func TestAlmaLinuxGetsOnlyALeadFromRedHat(t *testing.T) {
	d := fetch(t, "almalinux:9", map[string]string{bucket + "AlmaLinux/all.zip": errataZip(t, "AlmaLinux:9"), ovalURL: oval(t)})
	for _, r := range d.Records {
		if r.ID == "CVE-2026-1" && r.Status != advisory.Potential {
			t.Fatalf("Red Hat does not speak for AlmaLinux: %+v", r)
		}
	}
	if !strings.Contains(d.Window, "not as confirmed") {
		t.Fatal(d.Window)
	}
}

func TestUnfixedListThatCannotBeReadIsAGap(t *testing.T) {
	for name, body := range map[string]string{"missing": "", "damaged": "junk"} {
		bodies := map[string]string{bucket + "Red%20Hat/all.zip": errataZip(t, "Red Hat:enterprise_linux:9::baseos")}
		if body != "" {
			bodies[ovalURL] = body
		}
		if d := fetch(t, "rhel:9", bodies); len(d.Gaps) != 1 || d.Len() != 1 {
			t.Errorf("%s: %+v", name, d)
		}
	}
	d := fetch(t, "rhel:10", map[string]string{bucket + "Red%20Hat/all.zip": errataZip(t, "Red Hat:enterprise_linux:10::baseos")})
	if len(d.Gaps) != 1 {
		t.Fatalf("release 10 has no list: %+v", d.Gaps)
	}
}

func TestRockyUnderInvestigation(t *testing.T) {
	row := func(cve, component, status string) string {
		return `{"cve":"` + cve + `","component":"` + component + `","status":"In research","statusCode":"` + status + `","severity":"High","cvssV3Score":"8.0"}`
	}
	page := func(total string, rows ...string) string {
		return `{"data":[` + strings.Join(rows, ",") + `],"meta":{"total":` + total + `}}`
	}
	errata := errataZip(t, "Rocky Linux:9")
	web := &feeds{bodies: map[string]string{bucket + "Rocky%20Linux/all.zip": errata,
		tracker + "1": page("3", row("CVE-2026-1", "openssl", "under_investigation"), row("CVE-2026-2", "curl", "not_shipped")),
		tracker + "2": page("3", row("CVE-2026-3", "tar", "under_investigation"))}}
	for _, repo := range []string{"BaseOS", "AppStream", "CRB"} {
		base := "https://download.rockylinux.org/pub/rocky/9/" + repo + "/x86_64/os/"
		web.bodies[base+"repodata/repomd.xml"] = `<repomd><data type="updateinfo"><location href="repodata/updateinfo.xml.gz"/></data></repomd>`
		web.bodies[base+"repodata/updateinfo.xml.gz"] = gz(`<updates><update type="bugfix"><id>RLBA-2026:2</id></update></updates>`)
	}
	d, err := fetcher(web).Fetch(context.Background(), "rocky:9", nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := one(t, d, advisory.SourceKey("openssl"), "CVE-2026-1"); r.Status != advisory.Investigating || r.Severity != "high" {
		t.Fatalf("%+v", r)
	}
	one(t, d, advisory.SourceKey("tar"), "CVE-2026-3")
	// The one gap left is what Rocky Linux does not publish.
	if len(d.Records) != 3 || len(d.Gaps) != 1 || !strings.Contains(d.Gaps[0], "publishes no list") || !slices.Contains(web.asked, tracker+"2") {
		t.Fatalf("%+v %v %v", d.Records, d.Gaps, web.asked)
	}
	// A list that stops early is not the list.
	web.bodies[tracker+"2"] = page("3")
	if d, err = fetcher(web).Fetch(context.Background(), "rocky:9", nil); err != nil || len(d.Gaps) != 1 || !strings.Contains(d.Gaps[0], "could not be read") || len(d.Records) != 1 {
		t.Fatalf("%v %+v %+v", err, d.Gaps, d.Records)
	}
}
