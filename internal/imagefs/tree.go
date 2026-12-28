package imagefs

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"time"
)

// Limits bound what the layers of one image may hold.
type Limits struct {
	Entries int
	File    int64 // one regular file
	Total   int64 // all regular files of all layers
	// Names bounds the bytes of all path names, which are held in memory.
	Names int64
}

// maxName bounds one path or link target, as Linux bounds a path.
const maxName = 4096

// DefaultLimits suit images of a few gigabytes.
func DefaultLimits() Limits {
	return Limits{Entries: 2_000_000, File: 2 << 30, Total: 12 << 30, Names: 256 << 20}
}

const (
	whiteout = ".wh."
	opaque   = ".wh..wh..opq"
)

type node struct {
	mode     fs.FileMode
	uid, gid int
	off      int64
	size     int64
	link     string
	layer    int
	// skipped marks a file whose content was over the limit and is not held.
	skipped  bool
	children map[string]*node
}

// Version is one regular file as one layer wrote it.
type Version struct {
	Path  string
	Layer int
	n     *node
}

// Tree is the file system that applying layers in order produces. File contents
// are kept in one temporary file, addressed by offset.
type Tree struct {
	limits  Limits
	spool   *os.File
	used    int64
	entries int
	names   int64
	layers  int
	root    *node
	written []Version
	// Skipped lists files that were over a limit; their content is unknown.
	Skipped []string
}

// NewTree creates an empty tree. Close removes its temporary file.
func NewTree(limits Limits) (*Tree, error) {
	f, err := os.CreateTemp("", "lafke-image-*")
	if err != nil {
		return nil, err
	}
	return &Tree{limits: limits, spool: f, root: &node{mode: fs.ModeDir | 0o755, children: map[string]*node{}}}, nil
}

// Close releases the temporary file.
func (t *Tree) Close() error {
	err := t.spool.Close()
	return errors.Join(err, os.Remove(t.spool.Name()))
}

// Layers is the number of layers applied.
func (t *Tree) Layers() int { return t.layers }

// Apply adds one uncompressed layer on top of the tree.
func (t *Tree) Apply(r io.Reader) error {
	layer := t.layers
	t.layers++
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		// Names are cleaned below and never become host paths.
		if errors.Is(err, tar.ErrInsecurePath) && h != nil {
			err = nil
		}
		if err != nil {
			return fmt.Errorf("layer %d: %w", layer, err)
		}
		if len(h.Name) > maxName || len(h.Linkname) > maxName {
			return fmt.Errorf("layer %d: a path name is longer than %d bytes", layer, maxName)
		}
		t.names += int64(len(h.Name) + len(h.Linkname))
		if t.entries++; t.entries > t.limits.Entries || t.names > t.limits.Names {
			return errTooMany
		}
		if err := t.add(layer, h, tr); err != nil {
			return fmt.Errorf("layer %d: %w", layer, err)
		}
	}
}

func clean(name string) string { return strings.TrimPrefix(path.Clean("/"+name), "/") }

var (
	errTooMany = errors.New("the image holds more files than the limit")
	errLinks   = errors.New("a loop of symbolic links")
)

// dir returns the directory at name and its path without links, following links and
// creating what is missing. Each directory it creates counts as an entry, so a few
// deep names cannot grow the tree past the limit.
func (t *Tree) dir(name string, layer int) (*node, string, error) {
	n, links := t.root, 0
	parts := strings.Split(name, "/")
	var done []*node
	var real []string
	for len(parts) > 0 {
		p := parts[0]
		parts = parts[1:]
		switch p {
		case "", ".":
			continue
		case "..":
			if len(done) > 0 {
				n, done, real = done[len(done)-1], done[:len(done)-1], real[:len(real)-1]
			}
			continue
		}
		next := n.children[p]
		if next != nil && next.mode&fs.ModeSymlink != 0 {
			if links++; links > maxLinks {
				return nil, "", errLinks
			}
			if path.IsAbs(next.link) {
				n, done, real = t.root, nil, nil
			}
			parts = append(strings.Split(next.link, "/"), parts...)
			continue
		}
		if next == nil || !next.mode.IsDir() {
			if t.entries++; t.entries > t.limits.Entries {
				return nil, "", errTooMany
			}
			next = &node{mode: fs.ModeDir | 0o755, layer: layer, children: map[string]*node{}}
			n.children[p] = next
		}
		done, real = append(done, n), append(real, p)
		n = next
	}
	return n, path.Join(real...), nil
}

// clearLower removes what earlier layers put under a directory.
func clearLower(n *node, layer int) {
	for name, child := range n.children {
		if child.mode.IsDir() {
			clearLower(child, layer)
			if child.layer < layer && len(child.children) == 0 {
				delete(n.children, name)
			}
		} else if child.layer < layer {
			delete(n.children, name)
		}
	}
}

func (t *Tree) add(layer int, h *tar.Header, r io.Reader) error {
	name := clean(h.Name)
	if name == "" {
		return nil
	}
	parent, parentPath, err := t.dir(path.Dir(name), layer)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	base := path.Base(name)
	if base == opaque {
		clearLower(parent, layer)
		return nil
	}
	if target, ok := strings.CutPrefix(base, whiteout); ok {
		if c := parent.children[target]; c != nil && c.layer < layer {
			delete(parent.children, target)
		}
		return nil
	}
	n := &node{mode: h.FileInfo().Mode(), uid: h.Uid, gid: h.Gid, layer: layer}
	switch h.Typeflag {
	case tar.TypeDir:
		if old := parent.children[base]; old != nil && old.mode.IsDir() {
			old.mode, old.uid, old.gid, old.layer = n.mode, n.uid, n.gid, layer
			return nil
		}
		n.children = map[string]*node{}
	case tar.TypeSymlink:
		n.link = h.Linkname
		n.mode = fs.ModeSymlink | 0o777
	case tar.TypeLink:
		target := clean(h.Linkname)
		dir, _, err := t.dir(path.Dir(target), layer)
		if errors.Is(err, errLinks) {
			return nil
		}
		if err != nil {
			return err
		}
		old := dir.children[path.Base(target)]
		if old == nil || old.mode.IsDir() {
			return fmt.Errorf("%s: hard link to a file that is not there", name)
		}
		c := *old
		c.layer = layer
		n = &c
	case tar.TypeReg, tar.TypeGNUSparse:
		if h.Size > t.limits.File {
			n.skipped, n.size = true, h.Size
			t.Skipped = append(t.Skipped, name)
			break
		}
		if t.used+h.Size > t.limits.Total {
			return errors.New("the image is larger than the size limit")
		}
		size, err := io.Copy(io.NewOffsetWriter(t.spool, t.used), io.LimitReader(r, t.limits.Total-t.used+1))
		if err != nil {
			return err
		}
		if t.used+size > t.limits.Total {
			return errors.New("the image is larger than the size limit")
		}
		n.off, n.size = t.used, size
		t.used += size
		t.written = append(t.written, Version{Path: path.Join(parentPath, base), Layer: layer, n: n})
	default:
		// Devices and pipes have no content to inspect.
	}
	parent.children[base] = n
	return nil
}

// Removed lists the regular files some layer wrote that the final tree no longer
// shows: deleted or overwritten, yet still shipped with the image.
func (t *Tree) Removed() []Version {
	var out []Version
	for _, v := range t.written {
		if current, err := t.find(v.Path); err != nil || current.off != v.n.off || current.size != v.n.size {
			out = append(out, v)
		}
	}
	return out
}

// Content reads one version of a file.
func (t *Tree) Content(v Version) *io.SectionReader {
	return io.NewSectionReader(t.spool, v.n.off, v.n.size)
}

// FS is the final file system.
func (t *Tree) FS() FS { return New(treeFS{t}) }

// Owner returns the numeric owner of the file at a resolved path.
func (t *Tree) Owner(name string) (uid, gid int) {
	if n, err := t.find(name); err == nil {
		return n.uid, n.gid
	}
	return 0, 0
}

// find looks a path up without following links.
func (t *Tree) find(name string) (*node, error) {
	n := t.root
	if name != "." {
		for p := range strings.SplitSeq(name, "/") {
			if n = n.children[p]; n == nil {
				return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
			}
		}
	}
	return n, nil
}

// treeFS is the tree as it is stored, with links left as links.
type treeFS struct{ t *Tree }

func (f treeFS) Lstat(name string) (fs.FileInfo, error) {
	n, err := f.t.find(name)
	if err != nil {
		return nil, err
	}
	return info{path.Base(name), n}, nil
}

func (f treeFS) ReadLink(name string) (string, error) {
	n, err := f.t.find(name)
	if err != nil {
		return "", err
	}
	if n.mode&fs.ModeSymlink == 0 {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrInvalid}
	}
	return n.link, nil
}

func (f treeFS) ReadDir(name string) ([]fs.DirEntry, error) {
	n, err := f.t.find(name)
	if err != nil {
		return nil, err
	}
	if !n.mode.IsDir() {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrInvalid}
	}
	var out []fs.DirEntry
	for _, child := range slices.Sorted(maps.Keys(n.children)) {
		out = append(out, fs.FileInfoToDirEntry(info{child, n.children[child]}))
	}
	return out, nil
}

func (f treeFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	n, err := f.t.find(name)
	if err != nil {
		return nil, err
	}
	i := info{path.Base(name), n}
	switch {
	case n.mode.IsDir():
		entries, err := f.ReadDir(name)
		return &dirFile{info: i, entries: entries}, err
	case n.skipped:
		return nil, &fs.PathError{Op: "open", Path: name, Err: errors.New("larger than the size limit")}
	case n.mode&fs.ModeSymlink != 0:
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	return &file{io.NewSectionReader(f.t.spool, n.off, n.size), i}, nil
}

type info struct {
	name string
	n    *node
}

func (i info) Name() string       { return i.name }
func (i info) Size() int64        { return i.n.size }
func (i info) Mode() fs.FileMode  { return i.n.mode }
func (i info) ModTime() time.Time { return time.Time{} }
func (i info) IsDir() bool        { return i.n.mode.IsDir() }
func (i info) Sys() any           { return nil }

type file struct {
	*io.SectionReader
	info info
}

func (f *file) Stat() (fs.FileInfo, error) { return f.info, nil }
func (f *file) Close() error               { return nil }

type dirFile struct {
	info    info
	entries []fs.DirEntry
}

func (d *dirFile) Stat() (fs.FileInfo, error) { return d.info, nil }
func (d *dirFile) Close() error               { return nil }
func (d *dirFile) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: d.info.name, Err: fs.ErrInvalid}
}
func (d *dirFile) ReadDir(n int) ([]fs.DirEntry, error) {
	if n <= 0 {
		out := d.entries
		d.entries = nil
		return out, nil
	}
	if len(d.entries) == 0 {
		return nil, io.EOF
	}
	n = min(n, len(d.entries))
	out := d.entries[:n]
	d.entries = d.entries[n:]
	return out, nil
}
