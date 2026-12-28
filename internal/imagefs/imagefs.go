// Package imagefs reads the file system of a container image or an unpacked root
// directory without trusting it. Symbolic links resolve inside the tree, as they
// would inside the container, and image layers are applied without writing any file
// under a name the image chose.
package imagefs

import (
	"errors"
	"io/fs"
	"path"
	"strings"
)

// maxLinks bounds how many symbolic links one path may pass through.
const maxLinks = 40

var errLoop = errors.New("too many levels of symbolic links")

// FS is a file tree whose symbolic links are resolved against its own root.
type FS struct{ base fs.ReadLinkFS }

// New wraps a tree that does not follow symbolic links on its own behalf.
func New(base fs.ReadLinkFS) FS { return FS{base} }

// Resolve follows every symbolic link in name and returns the path it leads to,
// which never leaves the tree.
func (f FS) Resolve(name string) (string, error) { return resolve(f.base, name) }

func resolve(base fs.ReadLinkFS, name string) (string, error) {
	if !fs.ValidPath(name) {
		return "", &fs.PathError{Op: "resolve", Path: name, Err: fs.ErrInvalid}
	}
	parts := strings.Split(name, "/")
	var done []string
	links := 0
	for len(parts) > 0 {
		p := parts[0]
		parts = parts[1:]
		switch p {
		case "", ".":
			continue
		case "..":
			// The root is its own parent, as inside a container.
			done = done[:max(0, len(done)-1)]
			continue
		}
		next := path.Join(path.Join(done...), p)
		info, err := base.Lstat(next)
		if err != nil {
			return "", err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			done = append(done, p)
			continue
		}
		if links++; links > maxLinks {
			return "", &fs.PathError{Op: "resolve", Path: name, Err: errLoop}
		}
		target, err := base.ReadLink(next)
		if err != nil {
			return "", err
		}
		if path.IsAbs(target) {
			done = done[:0]
		}
		parts = append(strings.Split(target, "/"), parts...)
	}
	if len(done) == 0 {
		return ".", nil
	}
	return path.Join(done...), nil
}

var errSpecial = errors.New("not a regular file or directory")

// Open opens the file name leads to. A device or named pipe is refused: opening one
// could block the scan or read what is not part of the tree.
func (f FS) Open(name string) (fs.File, error) {
	real, err := f.Resolve(name)
	if err != nil {
		return nil, err
	}
	info, err := f.base.Lstat(real)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		return nil, &fs.PathError{Op: "open", Path: name, Err: errSpecial}
	}
	return f.base.Open(real)
}

// Stat describes the file name leads to.
func (f FS) Stat(name string) (fs.FileInfo, error) {
	real, err := f.Resolve(name)
	if err != nil {
		return nil, err
	}
	return f.base.Lstat(real)
}

// ReadDir lists the directory name leads to.
func (f FS) ReadDir(name string) ([]fs.DirEntry, error) {
	real, err := f.Resolve(name)
	if err != nil {
		return nil, err
	}
	return fs.ReadDir(f.base, real)
}

// Lstat describes name itself, following links only in its parent directories.
func (f FS) Lstat(name string) (fs.FileInfo, error) {
	real, err := f.parent(name)
	if err != nil {
		return nil, err
	}
	return f.base.Lstat(real)
}

// ReadLink returns the target of the link at name.
func (f FS) ReadLink(name string) (string, error) {
	real, err := f.parent(name)
	if err != nil {
		return "", err
	}
	return f.base.ReadLink(real)
}

func (f FS) parent(name string) (string, error) {
	dir, err := f.Resolve(path.Dir(name))
	if err != nil {
		return "", err
	}
	return path.Join(dir, path.Base(name)), nil
}
