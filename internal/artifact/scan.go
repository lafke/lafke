// Package artifact identifies the software inside built files: binaries, language
// packages and the directories and images that hold them. Everything it reads is
// untrusted. It executes nothing, writes nothing outside temporary files it removes,
// extracts no archive to a path, and follows no symbolic link.
package artifact

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/inventory"
)

// Limits bound what one scan reads, so a hostile or broken input ends in an
// incomplete result and not in exhausted memory, disk or time.
type Limits struct {
	Files    int   // files examined, archive entries included
	Entry    int64 // one file taken out of an archive
	Expanded int64 // all data decompressed from archives
	Depth    int   // archives inside archives
	Metadata int64 // one package metadata file
}

// DefaultLimits suit application artifacts and container images.
func DefaultLimits() Limits {
	return Limits{Files: 500_000, Entry: 512 << 20, Expanded: 4 << 30, Depth: 4, Metadata: 8 << 20}
}

// Result is what was identified and what could not be.
type Result struct {
	Components []inventory.Component
	Files      []finding.ArtifactFile
	Findings   []finding.Finding
	Checks     []finding.Check
}

// Scanner accumulates the result of examining files.
type Scanner struct {
	Result
	// Installed scans a whole system and not a build output: only what is installed
	// there is listed, and binaries are not judged for hardening.
	Installed bool
	// Skip leaves a file out, such as one an operating system package owns.
	Skip     func(name string) bool
	ctx      context.Context
	limits   Limits
	files    int
	expanded int64
	// notes collects the paths behind one check, so a report stays readable.
	notes map[note][]string
}

type note struct{ name, status, detail string }

// NewScanner returns a scanner with the given limits.
func NewScanner(ctx context.Context, limits Limits) *Scanner {
	return &Scanner{ctx: ctx, limits: limits, notes: map[note][]string{}}
}

// failed records that something that should have been read was not.
func (s *Scanner) failed(detail, file string) {
	status := inventory.StatusFailed
	// A system carries test data and odd files that no program loads; in a build
	// output every damaged file matters.
	if s.Installed && strings.HasPrefix(detail, "damaged") {
		status = inventory.StatusUnchecked
	}
	n := note{"artifact", status, detail}
	s.notes[n] = append(s.notes[n], file)
}

// unchecked records something lafke does not evaluate.
func (s *Scanner) unchecked(detail, file string) {
	n := note{"artifact", inventory.StatusUnchecked, detail}
	s.notes[n] = append(s.notes[n], file)
}

// Finish returns the result, with one check for each kind of gap.
func (s *Scanner) Finish() Result {
	var keys []note
	for n := range s.notes {
		keys = append(keys, n)
	}
	slices.SortFunc(keys, func(a, b note) int { return strings.Compare(a.status+a.detail, b.status+b.detail) })
	for _, n := range keys {
		files := s.notes[n]
		slices.Sort(files)
		detail := fmt.Sprintf("%s: %d file(s): %s", n.detail, len(files), strings.Join(files[:min(len(files), 10)], ", "))
		if len(files) > 10 {
			detail += ", ..."
		}
		s.Checks = append(s.Checks, finding.Check{Name: n.name, Status: n.status, Detail: detail})
	}
	s.notes = map[note][]string{}
	slices.SortStableFunc(s.Files, func(a, b finding.ArtifactFile) int { return strings.Compare(a.Path, b.Path) })
	return s.Result
}

var errLimit = errors.New("a size or count limit was reached")

// take counts one examined file.
func (s *Scanner) take(name string) bool {
	if s.ctx.Err() != nil {
		s.failed("the scan was interrupted", name)
		return false
	}
	if s.files++; s.files > s.limits.Files {
		s.failed("too many files; the rest were not examined", name)
		return false
	}
	return true
}

// Dir examines every regular file of a file system. Symbolic links are not followed:
// what they point to is examined where it is, if it is inside.
func (s *Scanner) Dir(fsys fs.FS, prefix string) {
	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			s.failed("cannot be read", prefix+name)
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if s.Skip != nil && s.Skip(name) {
			return nil
		}
		if !s.take(prefix + name) {
			return fs.SkipAll
		}
		s.open(fsys, name, prefix+name)
		return nil
	})
	if err != nil {
		s.failed("cannot be read", prefix)
	}
}

func (s *Scanner) open(fsys fs.FS, name, display string) {
	f, err := fsys.Open(name)
	if err != nil {
		s.failed("cannot be read", display)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		s.failed("cannot be read", display)
		return
	}
	if ra, ok := f.(io.ReaderAt); ok {
		s.examine(display, info.Size(), ra, 0)
		return
	}
	if !wanted(display, head(f)) {
		return
	}
	// The head was consumed, so the file is read again from the start.
	again, err := fsys.Open(name)
	if err != nil {
		s.failed("cannot be read", display)
		return
	}
	defer again.Close()
	s.buffered(display, again, 0)
}

// File examines one file that is already open for random access.
func (s *Scanner) File(name string, size int64, r io.ReaderAt) {
	if s.take(name) {
		s.examine(name, size, r, 0)
	}
}

func head(r io.Reader) []byte {
	buf := make([]byte, 8)
	n, _ := io.ReadFull(r, buf)
	return buf[:n]
}

// program examines an archive entry only if its first bytes are a program's or an
// archive's that lafke reads.
func (s *Scanner) program(name string, r io.Reader, depth int) {
	br := bufio.NewReader(r)
	h, _ := br.Peek(8)
	if wanted(name, h) {
		s.buffered(name, br, depth+1)
	}
}

// buffered holds an archive entry in memory, or on disk when large, and examines it.
func (s *Scanner) buffered(name string, r io.Reader, depth int) {
	limit := min(s.limits.Entry, s.limits.Expanded-s.expanded)
	if limit <= 0 {
		s.failed("the decompressed size limit was reached", name)
		return
	}
	var mem bytes.Buffer
	n, err := io.CopyN(&mem, r, min(limit+1, 32<<20))
	if err != nil && !errors.Is(err, io.EOF) {
		s.failed("damaged or truncated", name)
		return
	}
	if errors.Is(err, io.EOF) && n <= limit {
		s.expanded += n
		s.examine(name, n, bytes.NewReader(mem.Bytes()), depth)
		return
	}
	tmp, err := os.CreateTemp("", "lafke-artifact-*")
	if err != nil {
		s.failed("no temporary space", name)
		return
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	n, err = io.Copy(tmp, io.LimitReader(io.MultiReader(&mem, r), limit+1))
	s.expanded += n
	switch {
	case err != nil:
		s.failed("damaged or truncated", name)
	case n > limit:
		s.failed("larger than the size limit", name)
	default:
		s.examine(name, n, tmp, depth)
	}
}

func isELF(h []byte) bool { return bytes.HasPrefix(h, []byte("\x7fELF")) }
func isPE(h []byte) bool  { return bytes.HasPrefix(h, []byte("MZ")) }
func isZip(h []byte) bool { return bytes.HasPrefix(h, []byte("PK\x03\x04")) }
func isGzip(h []byte) bool {
	return len(h) > 2 && h[0] == 0x1f && h[1] == 0x8b
}

// isMachO reports a thin or universal Mach-O. A universal file shares its magic with
// a Java class file, whose next word is a version far above any architecture count.
func isMachO(h []byte) bool {
	if len(h) < 8 {
		return false
	}
	switch string(h[:4]) {
	case "\xfe\xed\xfa\xce", "\xfe\xed\xfa\xcf", "\xce\xfa\xed\xfe", "\xcf\xfa\xed\xfe":
		return true
	case "\xca\xfe\xba\xbe":
		return h[4] == 0 && h[5] == 0 && h[6] == 0 && h[7] > 0 && h[7] < 20
	}
	return false
}

var javaArchives = []string{".jar", ".war", ".ear"}
var zipPackages = []string{".whl", ".nupkg", ".zip", ".egg"}

// wanted reports whether a file can tell anything, from its name and first bytes.
func wanted(name string, h []byte) bool {
	ext := strings.ToLower(path.Ext(name))
	return metadataKind(name) != "" || isELF(h) || isPE(h) || isMachO(h) ||
		isZip(h) && (slices.Contains(javaArchives, ext) || slices.Contains(zipPackages, ext)) ||
		isGzip(h) && packageTarball(name)
}

func packageTarball(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".crate")
}

func (s *Scanner) examine(name string, size int64, r io.ReaderAt, depth int) {
	h := head(io.NewSectionReader(r, 0, size))
	ext := strings.ToLower(path.Ext(name))
	switch {
	case metadataKind(name) != "":
		if size > s.limits.Metadata {
			s.failed("package metadata is larger than the limit", name)
			return
		}
		raw, err := io.ReadAll(io.NewSectionReader(r, 0, size))
		if err != nil {
			s.failed("cannot be read", name)
			return
		}
		s.metadata(metadataKind(name), name, raw)
	case isELF(h) || isPE(h) || isMachO(h):
		s.guard(name, func() { s.binary(name, size, r, h) })
	case s.Installed && !slices.Contains(javaArchives, ext):
		// A package archive lying in an image is not installed software.
		return
	case isZip(h) && (slices.Contains(javaArchives, ext) || slices.Contains(zipPackages, ext)):
		s.zip(name, size, r, depth)
	case isGzip(h) && packageTarball(name):
		s.tarball(name, size, r, depth)
	case slices.Contains(javaArchives, ext) || slices.Contains(zipPackages, ext) || packageTarball(name):
		s.failed("not the archive its name says, or damaged", name)
	}
}

// guard runs a parser of the standard library that is not hardened against crafted
// input, so that one file cannot end the whole scan.
func (s *Scanner) guard(name string, parse func()) {
	defer func() {
		if recover() != nil {
			s.failed("damaged in a way that stopped its parser", name)
		}
	}()
	parse()
}

// record adds a file that was analyzed, with its digest.
func (s *Scanner) record(f finding.ArtifactFile, size int64, r io.ReaderAt) finding.ArtifactFile {
	sum := sha256.New()
	if _, err := io.Copy(sum, io.NewSectionReader(r, 0, size)); err == nil {
		f.SHA256 = hex.EncodeToString(sum.Sum(nil))
	} else {
		s.failed("cannot be read", f.Path)
	}
	f.Size = size
	s.Files = append(s.Files, f)
	return f
}

// library adds a language package found in a file.
func (s *Scanner) library(ecosystem, name, version, file, evidence, license string) {
	if name == "" {
		return
	}
	s.Components = append(s.Components, inventory.Component{
		Kind: inventory.KindLibrary, Ecosystem: ecosystem, Name: name, Version: version,
		Paths: []string{file}, Evidence: evidence, License: license,
	})
}
