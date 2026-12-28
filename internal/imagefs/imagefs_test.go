package imagefs_test

import (
	"archive/tar"
	"bytes"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/lafke/lafke/internal/imagefs"
)

// layer builds a tar. A name ending in "/" is a directory; a value starting with
// "->" is a symbolic link and with "=>" a hard link.
func layer(t testing.TB, entries ...[2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, e := range entries {
		h := &tar.Header{Name: e[0], Mode: 0o644, Typeflag: tar.TypeReg, Size: int64(len(e[1]))}
		switch {
		case strings.HasSuffix(e[0], "/"):
			h.Typeflag, h.Size, h.Mode = tar.TypeDir, 0, 0o755
		case strings.HasPrefix(e[1], "->"):
			h.Typeflag, h.Size, h.Linkname = tar.TypeSymlink, 0, e[1][2:]
		case strings.HasPrefix(e[1], "=>"):
			h.Typeflag, h.Size, h.Linkname = tar.TypeLink, 0, e[1][2:]
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := io.WriteString(w, e[1]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func tree(t *testing.T, layers ...[]byte) *imagefs.Tree {
	t.Helper()
	tr, err := imagefs.NewTree(imagefs.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	for _, l := range layers {
		if err := tr.Apply(bytes.NewReader(l)); err != nil {
			t.Fatal(err)
		}
	}
	return tr
}

func TestLayers(t *testing.T) {
	tr := tree(t,
		layer(t,
			[2]string{"usr/lib/os-release", "ID=debian\n"},
			[2]string{"etc/os-release", "->../usr/lib/os-release"},
			[2]string{"lib", "->usr/lib"},
			[2]string{"etc/secret", "token"},
			[2]string{"opt/app/old.txt", "old"},
			[2]string{"opt/app/sub/deep", "deep"},
			[2]string{"etc/passwd", "v1"},
		),
		layer(t,
			[2]string{"etc/.wh.secret", ""},
			[2]string{"opt/app/.wh..wh..opq", ""},
			[2]string{"opt/app/new.txt", "new"},
			// Written through the linked directory of a merged /usr.
			[2]string{"lib/added", "added"},
			[2]string{"etc/passwd", "v2"},
			[2]string{"etc/passwd.bak", "=>etc/passwd"},
			[2]string{"escape", "->../../../../etc/passwd"},
			[2]string{"loop", "->loop"},
			[2]string{"../../outside", "stays inside"},
		),
	)
	fsys := tr.FS()
	for name, want := range map[string]string{
		"etc/os-release": "ID=debian\n", "opt/app/new.txt": "new", "usr/lib/added": "added", "lib/added": "added",
		"etc/passwd": "v2", "etc/passwd.bak": "v2", "escape": "v2", "outside": "stays inside",
	} {
		if got, err := fs.ReadFile(fsys, name); err != nil || string(got) != want {
			t.Errorf("%s = %q, %v; want %q", name, got, err, want)
		}
	}
	for _, name := range []string{"etc/secret", "opt/app/old.txt", "opt/app/sub/deep", "loop"} {
		if _, err := fs.ReadFile(fsys, name); err == nil {
			t.Errorf("%s is still readable", name)
		}
	}
	var removed []string
	for _, v := range tr.Removed() {
		body, _ := io.ReadAll(tr.Content(v))
		removed = append(removed, v.Path+"="+string(body))
	}
	slices.Sort(removed)
	want := []string{"etc/passwd=v1", "etc/secret=token", "opt/app/old.txt=old", "opt/app/sub/deep=deep"}
	if !slices.Equal(removed, want) {
		t.Errorf("removed = %q, want %q", removed, want)
	}
	if err := fstest.TestFS(tree(t, layer(t, [2]string{"a/b", "c"})).FS(), "a/b"); err != nil {
		t.Error(err)
	}
}

func TestDirectoryLinksStayInside(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "host-secret"), []byte("host"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(outside, "host-secret"), filepath.Join(dir, "absolute")); err != nil {
		t.Skip("no symbolic links:", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if got, err := fs.ReadFile(imagefs.New(root.FS().(fs.ReadLinkFS)), "absolute"); err == nil {
		t.Errorf("read a host file through a link: %q", got)
	}
}

func FuzzLayer(f *testing.F) {
	f.Add(layer(f, [2]string{"a/", ""}, [2]string{"a/b", "->../.."}, [2]string{"a/.wh..wh..opq", ""}, [2]string{"a/b/c", "x"}))
	f.Fuzz(func(t *testing.T, raw []byte) {
		tr, err := imagefs.NewTree(imagefs.Limits{Entries: 200, File: 1 << 16, Total: 1 << 20, Names: 1 << 16})
		if err != nil {
			t.Fatal(err)
		}
		defer tr.Close()
		if tr.Apply(bytes.NewReader(raw)) != nil {
			return
		}
		fsys := tr.FS()
		tr.Removed()
		_ = fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				_, _ = fs.ReadFile(fsys, name)
			}
			return nil
		})
	})
}

func TestDeepAndLongNamesAreBounded(t *testing.T) {
	deep := strings.Repeat("d/", 100) + "f"
	for name, layers := range map[string][]byte{
		"deep": layer(t, [2]string{deep, "x"}),
		"long": layer(t, [2]string{strings.Repeat("n", 5000), "x"}),
	} {
		tr, err := imagefs.NewTree(imagefs.Limits{Entries: 50, File: 1 << 10, Total: 1 << 20, Names: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		if err := tr.Apply(bytes.NewReader(layers)); err == nil {
			t.Errorf("%s: applied a layer over the limit", name)
		}
		tr.Close()
	}
}
