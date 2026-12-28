package rpmdb

import (
	"encoding/binary"
	"fmt"
	"io"
)

// The layout of rpm's ndb database, Packages.db, which SUSE uses: a header and a table
// of slots in the first pages, each naming the blocks of one package.
const (
	ndbPage  = 4096
	ndbBlock = 16
	ndbSlot  = 16

	ndbHeaderMagic = 0x506d7052 // "RpmP"
	ndbSlotMagic   = 0x746f6c53 // "Slot"
	ndbBlobMagic   = 0x53626c42 // "BlbS"

	maxSlotPages = 512
)

// ReadNDB lists the packages of an rpm Packages.db file of the given size.
func ReadNDB(r io.ReaderAt, size int64) ([]Package, error) {
	word := binary.LittleEndian.Uint32
	head := make([]byte, 32)
	if _, err := r.ReadAt(head, 0); err != nil || word(head) != ndbHeaderMagic || word(head[4:]) != 0 {
		return nil, errFormat
	}
	pages := int64(word(head[12:]))
	if pages < 1 || pages > maxSlotPages || pages*ndbPage > size {
		return nil, errFormat
	}
	slots := make([]byte, pages*ndbPage)
	if _, err := r.ReadAt(slots, 0); err != nil {
		return nil, fmt.Errorf("%w: %w", errFormat, err)
	}
	var out []Package
	var read int64
	// The header takes the place of the first two slots.
	for at := 2 * ndbSlot; at < len(slots); at += ndbSlot {
		if word(slots[at:]) != ndbSlotMagic {
			return nil, fmt.Errorf("%w: a slot is damaged", errFormat)
		}
		index, block := word(slots[at+4:]), int64(word(slots[at+8:]))
		if block == 0 {
			continue
		}
		blob := make([]byte, ndbBlock)
		if _, err := r.ReadAt(blob, block*ndbBlock); err != nil || word(blob) != ndbBlobMagic || word(blob[4:]) != index {
			return nil, fmt.Errorf("%w: package %d is not where its slot says", errFormat, index)
		}
		length := int64(word(blob[12:]))
		// Slots that share blocks would read one large package over and over.
		if read += length; length > maxHeader || block*ndbBlock+ndbBlock+length > size || read > size || len(out) >= maxPackages {
			return nil, errFormat
		}
		data := make([]byte, length)
		if _, err := r.ReadAt(data, block*ndbBlock+ndbBlock); err != nil {
			return nil, fmt.Errorf("%w: %w", errFormat, err)
		}
		p, err := header(data)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}
