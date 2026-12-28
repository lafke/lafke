package rpmdb_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/lafke/lafke/internal/host/rpmdb"
)

// headerBlob builds an rpm header holding string tags.
func headerBlob(tags map[uint32]string) []byte {
	var index, data []byte
	for tag, value := range tags {
		for _, x := range []uint32{tag, 6, uint32(len(data)), 1} {
			index = binary.BigEndian.AppendUint32(index, x)
		}
		data = append(append(data, value...), 0)
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(len(tags)))
	out = binary.BigEndian.AppendUint32(out, uint32(len(data)))
	return append(append(out, index...), data...)
}

// ndb builds a Packages.db with one page of slots and one blob per header.
func ndb(headers ...[]byte) []byte {
	le := binary.LittleEndian
	out := make([]byte, 4096)
	le.PutUint32(out, 0x506d7052)
	le.PutUint32(out[12:], 1)
	for at := 32; at < 4096; at += 16 {
		le.PutUint32(out[at:], 0x746f6c53)
	}
	for i, h := range headers {
		block := len(out) / 16
		slot := out[32+16*i:]
		le.PutUint32(slot[4:], uint32(i+1))
		le.PutUint32(slot[8:], uint32(block))
		le.PutUint32(slot[12:], uint32((16+len(h)+15)/16))
		out = le.AppendUint32(out, 0x53626c42)
		out = le.AppendUint32(out, uint32(i+1))
		out = le.AppendUint32(out, 0)
		out = le.AppendUint32(out, uint32(len(h)))
		out = append(out, h...)
		out = append(out, make([]byte, (16-len(out)%16)%16)...)
	}
	return out
}

func readNDB(raw []byte) ([]rpmdb.Package, error) {
	return rpmdb.ReadNDB(bytes.NewReader(raw), int64(len(raw)))
}

func ndbFixture() []byte {
	return ndb(headerBlob(map[uint32]string{1000: "bash", 1001: "5.2.37", 1002: "160000.1.1", 1014: "GPL-3.0-or-later", 1022: "x86_64", 1044: "bash-5.2.37-160000.1.1.src.rpm"}),
		headerBlob(map[uint32]string{1000: "glibc", 1001: "2.40", 1002: "160000.7.1"}))
}

func TestReadNDB(t *testing.T) {
	got, err := readNDB(ndbFixture())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "bash" || got[0].Version != "5.2.37" || got[0].SourceRPM != "bash-5.2.37-160000.1.1.src.rpm" || got[1].Name != "glibc" || got[0].License != "GPL-3.0-or-later" {
		t.Fatalf("%+v", got)
	}
}

func TestReadNDBRejectsDamage(t *testing.T) {
	change := func(at int, value uint32) []byte {
		raw := ndbFixture()
		binary.LittleEndian.PutUint32(raw[at:], value)
		return raw
	}
	for name, damaged := range map[string][]byte{
		"empty":            nil,
		"wrong magic":      change(0, 1),
		"too many pages":   change(12, 1<<30),
		"damaged slot":     change(32, 0),
		"block outside":    change(40, 1<<31),
		"another package":  change(36, 9),
		"oversized length": change(4096+12, 1<<31),
		"truncated":        ndbFixture()[:4100],
	} {
		if got, err := readNDB(damaged); err == nil {
			t.Errorf("%s: read %d packages without an error", name, len(got))
		}
	}
}

func FuzzReadNDB(f *testing.F) {
	f.Add(ndbFixture())
	f.Fuzz(func(t *testing.T, raw []byte) { _, _ = readNDB(raw) })
}
