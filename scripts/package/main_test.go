package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestArchive(t *testing.T) {
	for _, windows := range []bool{false, true} {
		dir := t.TempDir()
		name := "lafke"
		if windows {
			name += ".exe"
		}
		paths := []string{filepath.Join(dir, name), filepath.Join(dir, "LICENSE")}
		for _, p := range paths {
			if err := os.WriteFile(p, []byte("sample"), 0755); err != nil {
				t.Fatal(err)
			}
		}
		var b bytes.Buffer
		if err := pack(&b, windows, paths...); err != nil {
			t.Fatal(err)
		}
		if windows {
			r, e := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
			if e != nil || len(r.File) != 2 || r.File[0].Name != name || r.File[1].Name != "LICENSE" {
				t.Fatal(e)
			}
			continue
		}
		gz, e := gzip.NewReader(&b)
		if e != nil {
			t.Fatal(e)
		}
		r := tar.NewReader(gz)
		for _, p := range paths {
			h, e := r.Next()
			if e != nil || h.Name != filepath.Base(p) || h.Mode&0111 == 0 {
				t.Fatal(e)
			}
		}
		if _, e = r.Next(); e != io.EOF {
			t.Fatal(e)
		}
	}
}
