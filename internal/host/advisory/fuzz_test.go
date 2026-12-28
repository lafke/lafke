package advisory

import (
	"bytes"
	"testing"
)

func FuzzOVAL(f *testing.F) {
	f.Add([]byte(`<oval_definitions><definitions><definition class="vulnerability"><metadata><reference source="CVE" ref_id="CVE-2026-1"/><advisory><affected><resolution state="Affected"><component>zlib</component></resolution></affected></advisory></metadata></definition></definitions></oval_definitions>`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if records, err := readOVAL(bytes.NewReader(raw)); err != nil && records != nil {
			t.Error("records from a file that could not be read")
		}
	})
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{"schema":1,"id":"osv:pypi","records":[{"package":"demo","id":"CVE-2026-1","status":"fixed","fixed":"1"}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var d Dataset
		total, err := decode(bytes.NewReader(raw), &d, func(name string) bool { return name == "demo" })
		if err == nil && len(d.Records) > total {
			t.Errorf("kept %d of %d records", len(d.Records), total)
		}
	})
}
