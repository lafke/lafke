package artifact

import (
	"archive/zip"
	"bytes"
	"errors"
	"strconv"
	"testing"
)

func TestZipDirectoryIsBounded(t *testing.T) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	// Long names fill the directory without many entries.
	name := string(bytes.Repeat([]byte("a"), 60_000))
	for i := range maxDirectory/len(name) + 8 {
		if _, err := w.CreateHeader(&zip.FileHeader{Name: name + strconv.Itoa(i), Method: zip.Store}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := openZip(bytes.NewReader(buf.Bytes()), int64(buf.Len())); !errors.Is(err, errDirectory) {
		t.Fatalf("err = %v", err)
	}
}
