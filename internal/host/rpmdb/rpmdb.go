// Package rpmdb reads the SQLite package database of rpm without rpm and without
// SQLite, so that the database of an untrusted image is only ever parsed. It reads
// the one table rpm writes and nothing else.
package rpmdb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// Package is one installed package.
type Package struct {
	Name    string
	Epoch   int
	Version string
	Release string
	Arch    string
	Vendor  string
	License string
	// SourceRPM is the file name of the source package.
	SourceRPM string
	Files     []string
}

var errFormat = errors.New("not a readable rpm database")

const (
	maxHeader   = 64 << 20
	maxPackages = 100_000
	maxDepth    = 20
)

type db struct {
	r                io.ReaderAt
	pageSize, usable int
	pages            int
	visited          int
}

// Read lists the packages of an rpmdb.sqlite file of the given size.
func Read(r io.ReaderAt, size int64) ([]Package, error) {
	head := make([]byte, 100)
	if _, err := r.ReadAt(head, 0); err != nil || string(head[:16]) != "SQLite format 3\x00" {
		return nil, errFormat
	}
	d := &db{r: r, pageSize: int(binary.BigEndian.Uint16(head[16:]))}
	if d.pageSize == 1 {
		d.pageSize = 65536
	}
	if d.pageSize < 512 || d.pageSize&(d.pageSize-1) != 0 {
		return nil, errFormat
	}
	d.usable = d.pageSize - int(head[20])
	d.pages = int(size / int64(d.pageSize))
	if d.usable < 480 {
		return nil, errFormat
	}

	root := 0
	err := d.walk(1, 0, func(record []byte) error {
		cols, err := columns(record)
		if err != nil {
			return err
		}
		if len(cols) >= 4 && string(cols[0].data) == "table" && strings.EqualFold(string(cols[1].data), "Packages") {
			root = int(cols[3].int())
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if root < 2 {
		return nil, errFormat
	}
	var out []Package
	d.visited = 0
	err = d.walk(root, 0, func(record []byte) error {
		cols, err := columns(record)
		if err != nil {
			return err
		}
		if len(cols) < 2 {
			return errFormat
		}
		p, err := header(cols[1].data)
		if err != nil {
			return err
		}
		if len(out) >= maxPackages {
			return errFormat
		}
		out = append(out, p)
		return nil
	})
	return out, err
}

func (d *db) page(n int) ([]byte, error) {
	if n < 1 || n > d.pages {
		return nil, fmt.Errorf("%w: page %d is outside the file", errFormat, n)
	}
	// A page reached twice is a cycle.
	if d.visited++; d.visited > d.pages {
		return nil, fmt.Errorf("%w: pages form a loop", errFormat)
	}
	b := make([]byte, d.pageSize)
	_, err := d.r.ReadAt(b, int64(n-1)*int64(d.pageSize))
	return b, err
}

// walk calls f with the record of every row of the table b-tree rooted at page n.
func (d *db) walk(n, depth int, f func([]byte) error) error {
	if depth > maxDepth {
		return errFormat
	}
	b, err := d.page(n)
	if err != nil {
		return err
	}
	at := 0
	if n == 1 {
		at = 100
	}
	kind := b[at]
	cells := int(binary.BigEndian.Uint16(b[at+3:]))
	pointers := at + 8
	if kind == 0x05 {
		pointers = at + 12
	}
	if (kind != 0x05 && kind != 0x0d) || pointers+2*cells > len(b) {
		return errFormat
	}
	for i := range cells {
		c := int(binary.BigEndian.Uint16(b[pointers+2*i:]))
		if c >= len(b)-4 {
			return errFormat
		}
		if kind == 0x05 {
			if err := d.walk(int(binary.BigEndian.Uint32(b[c:])), depth+1, f); err != nil {
				return err
			}
			continue
		}
		record, err := d.payload(b, c)
		if err != nil {
			return err
		}
		if err := f(record); err != nil {
			return err
		}
	}
	if kind == 0x05 {
		return d.walk(int(binary.BigEndian.Uint32(b[at+8:])), depth+1, f)
	}
	return nil
}

// payload assembles a table leaf cell's record, following its overflow pages.
func (d *db) payload(page []byte, at int) ([]byte, error) {
	size, n := varint(page[at:])
	if n == 0 || size > maxHeader {
		return nil, errFormat
	}
	at += n
	_, n = varint(page[at:])
	if n == 0 {
		return nil, errFormat
	}
	at += n
	total, local := int(size), int(size)
	if most := d.usable - 35; total > most {
		least := (d.usable-12)*32/255 - 23
		local = least + (total-least)%(d.usable-4)
		if local > most {
			local = least
		}
	}
	if at+local > len(page) {
		return nil, errFormat
	}
	out := append([]byte(nil), page[at:at+local]...)
	if local == total {
		return out, nil
	}
	if at+local+4 > len(page) {
		return nil, errFormat
	}
	next := int(binary.BigEndian.Uint32(page[at+local:]))
	for len(out) < total {
		p, err := d.page(next)
		if err != nil {
			return nil, err
		}
		out = append(out, p[4:4+min(total-len(out), d.usable-4)]...)
		next = int(binary.BigEndian.Uint32(p))
	}
	return out, nil
}

// varint is SQLite's big-endian variable length integer; n is 0 when b is short.
func varint(b []byte) (v uint64, n int) {
	for i := range min(len(b), 9) {
		if i == 8 {
			return v<<8 | uint64(b[i]), 9
		}
		v = v<<7 | uint64(b[i]&0x7f)
		if b[i] < 0x80 {
			return v, i + 1
		}
	}
	return 0, 0
}

type column struct {
	serial uint64
	data   []byte
}

func (c column) int() int64 {
	switch c.serial {
	case 8:
		return 0
	case 9:
		return 1
	}
	var v int64
	for _, b := range c.data {
		v = v<<8 | int64(b)
	}
	return v
}

func columns(record []byte) ([]column, error) {
	headerSize, n := varint(record)
	if n == 0 || headerSize > uint64(len(record)) || headerSize < uint64(n) {
		return nil, errFormat
	}
	types, body := record[n:headerSize], record[headerSize:]
	var out []column
	for len(types) > 0 {
		serial, n := varint(types)
		if n == 0 {
			return nil, errFormat
		}
		types = types[n:]
		var size uint64
		switch {
		case serial >= 12:
			size = (serial - 12) / 2
		case serial == 7 || serial == 6:
			size = 8
		case serial == 5:
			size = 6
		case serial >= 1 && serial <= 4:
			size = serial
		}
		if size > uint64(len(body)) {
			return nil, errFormat
		}
		out = append(out, column{serial, body[:size]})
		body = body[size:]
	}
	return out, nil
}

const (
	tagName       = 1000
	tagVersion    = 1001
	tagRelease    = 1002
	tagEpoch      = 1003
	tagVendor     = 1011
	tagLicense    = 1014
	tagSourceRPM  = 1044
	tagArch       = 1022
	tagDirIndexes = 1116
	tagBaseNames  = 1117
	tagDirNames   = 1118

	typeInt32       = 4
	typeString      = 6
	typeStringArray = 8
	typeI18N        = 9
)

// header parses the blob rpm stores for one package.
func header(b []byte) (Package, error) {
	var p Package
	if len(b) < 8 {
		return p, errFormat
	}
	entries, length := uint64(binary.BigEndian.Uint32(b)), uint64(binary.BigEndian.Uint32(b[4:]))
	if entries > 1<<16 || 8+16*entries+length > uint64(len(b)) {
		return p, errFormat
	}
	store := b[8+16*entries : 8+16*entries+length]
	var bases, dirs []string
	var indexes []uint32
	for i := range entries {
		e := b[8+16*i:]
		tag, kind := binary.BigEndian.Uint32(e), binary.BigEndian.Uint32(e[4:])
		offset, count := uint64(binary.BigEndian.Uint32(e[8:])), uint64(binary.BigEndian.Uint32(e[12:]))
		if offset >= length || count > length {
			continue
		}
		data := store[offset:]
		text := func() []string {
			var out []string
			for range count {
				s, _, ok := strings.Cut(string(data[:min(len(data), 4096)]), "\x00")
				if !ok {
					break
				}
				out = append(out, s)
				data = data[len(s)+1:]
			}
			return out
		}
		one := func() string {
			if kind != typeString && kind != typeI18N {
				return ""
			}
			count = 1
			if v := text(); len(v) == 1 {
				return v[0]
			}
			return ""
		}
		numbers := func() []uint32 {
			if kind != typeInt32 || 4*count > uint64(len(data)) {
				return nil
			}
			out := make([]uint32, count)
			for i := range out {
				out[i] = binary.BigEndian.Uint32(data[4*i:])
			}
			return out
		}
		switch tag {
		case tagName:
			p.Name = one()
		case tagVersion:
			p.Version = one()
		case tagRelease:
			p.Release = one()
		case tagLicense:
			p.License = one()
		case tagVendor:
			p.Vendor = one()
		case tagSourceRPM:
			p.SourceRPM = one()
		case tagArch:
			p.Arch = one()
		case tagEpoch:
			if v := numbers(); len(v) > 0 {
				p.Epoch = int(v[0])
			}
		case tagBaseNames:
			if kind == typeStringArray {
				bases = text()
			}
		case tagDirNames:
			if kind == typeStringArray {
				dirs = text()
			}
		case tagDirIndexes:
			indexes = numbers()
		}
	}
	if p.Name == "" || p.Version == "" {
		return p, fmt.Errorf("%w: a package without a name or version", errFormat)
	}
	if len(indexes) == len(bases) {
		for i, base := range bases {
			if int(indexes[i]) < len(dirs) {
				p.Files = append(p.Files, path.Join(dirs[indexes[i]], base))
			}
		}
	}
	return p, nil
}
