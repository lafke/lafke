package rpmdb_test

import (
	"bytes"
	"os"
	"testing"

	"github.com/lafke/lafke/internal/host/rpmdb"
)

// The fixture was written by sqlite3 with 512 byte pages, so it has interior pages
// and a record that spills into overflow pages.
func fixture(t testing.TB) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/rpmdb.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func read(raw []byte) ([]rpmdb.Package, error) {
	return rpmdb.Read(bytes.NewReader(raw), int64(len(raw)))
}

func TestRead(t *testing.T) {
	got, err := read(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 61 {
		t.Fatalf("%d packages", len(got))
	}
	p := got[0]
	if p.Name != "openssl-libs" || p.Epoch != 1 || p.Version != "3.2.2" || p.Release != "6.el9" || p.Arch != "x86_64" ||
		p.Vendor != "AlmaLinux" || len(p.Files) != 80 || p.Files[79][:18] != "/usr/lib64/file079" {
		t.Errorf("%+v", p)
	}
	if got[60].Name != "pkg59" {
		t.Errorf("last = %s", got[60].Name)
	}
}

func TestReadRejectsDamage(t *testing.T) {
	raw := fixture(t)
	for name, damaged := range map[string][]byte{
		"empty":      nil,
		"not sqlite": []byte("Berkeley DB or anything else, long enough to fill a header...................................."),
		"truncated":  raw[:len(raw)/2],
	} {
		if got, err := read(damaged); err == nil {
			t.Errorf("%s: read %d packages without an error", name, len(got))
		}
	}
}

func FuzzRead(f *testing.F) {
	f.Add(fixture(f))
	f.Fuzz(func(t *testing.T, raw []byte) { _, _ = read(raw) })
}
