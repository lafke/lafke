package advisory

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

const vexSample = `{
 "document": {"title": "x", "aggregate_severity": {"text": "Moderate"}, "notes": [{"text": "a \"quoted\" \\ note ]}"}]},
 "product_tree": {"branches": [{"product": {"product_id": "red_hat_enterprise_linux_10:ignored"}}]},
 "vulnerabilities": [{
  "cve": "CVE-2026-1",
  "product_status": {
   "fixed": ["AppStream-10.2.Z:python3.14-0:3.14.4-2.el10_2.src"],
   "known_affected": ["red_hat_enterprise_linux_10:python3-libs", "red_hat_enterprise_linux_10:python3.12.src", "red_hat_enterprise_linux_9:python3", "red_hat_enterprise_linux_10:kernel-debug"],
   "under_investigation": ["red_hat_enterprise_linux_10:curl"],
   "known_not_affected": ["red_hat_enterprise_linux_10:vim"]
  },
  "remediations": [{"category": "none_available", "details": "Fix deferred", "product_ids": ["red_hat_enterprise_linux_10:python3-libs"]}],
  "scores": [{"cvss_v3": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N"}, "products": ["red_hat_enterprise_linux_10:python3-libs"]}],
  "threats": [{"category": "impact", "details": "Important", "product_ids": ["red_hat_enterprise_linux_10:python3-libs"]}]
 }]
}`

func vexArchiveOf(t *testing.T, docs ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for i, d := range docs {
		tw.WriteHeader(&tar.Header{Name: "2026/cve-" + string(rune('a'+i)) + ".json", Mode: 0o644, Size: int64(len(d)), Typeflag: tar.TypeReg})
		io.WriteString(tw, d)
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

func TestVEXArchiveListsWhatHasNoFix(t *testing.T) {
	var got []Record
	err := readVEXArchive(context.Background(), bytes.NewReader(vexArchiveOf(t, vexSample)), "10", func(r Record) { got = append(got, r) })
	if err != nil {
		t.Fatal(err)
	}
	want := []Record{
		{Package: "python3-libs", ID: "CVE-2026-1", Status: Open, Severity: "high", CVSS: 7.5, Vector: "CVSS:3.1/AV:N", Note: "Red Hat has deferred the fix"},
		{Package: "src:python3.12", ID: "CVE-2026-1", Status: Open, Severity: "medium"},
		{Package: "curl", ID: "CVE-2026-1", Status: Investigating, Severity: "medium"},
	}
	if !slices.EqualFunc(got, want, func(a, b Record) bool {
		return a.Package == b.Package && a.ID == b.ID && a.Status == b.Status && a.Severity == b.Severity && a.CVSS == b.CVSS && a.Vector == b.Vector && a.Note == b.Note
	}) {
		t.Fatalf("%+v", got)
	}
}

func TestDamagedVEXArchivesFail(t *testing.T) {
	good := vexArchiveOf(t, vexSample)
	deep := `{"product_tree":` + strings.Repeat("[", 1000) + strings.Repeat("]", 1000) + `}`
	for name, data := range map[string][]byte{
		"truncated zstd":     good[:len(good)/2],
		"not zstd":           []byte("plain text"),
		"truncated document": vexArchiveOf(t, vexSample[:len(vexSample)/2]),
		"wrong shape":        vexArchiveOf(t, `[1]`),
		"nested too deep":    vexArchiveOf(t, deep),
		"no document":        vexArchiveOf(t),
	} {
		if err := readVEXArchive(context.Background(), bytes.NewReader(data), "10", func(Record) {}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func FuzzVEX(f *testing.F) {
	f.Add(vexSample)
	f.Fuzz(func(t *testing.T, doc string) {
		buffer := bufio.NewReaderSize(strings.NewReader(doc), 16)
		readVEX(skim{buffer}, "red_hat_enterprise_linux_10:", func(Record) {})
	})
}
