package advisory

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

var (
	// ErrMissing reports a dataset that was never downloaded.
	ErrMissing = errors.New("not downloaded")
	// ErrCorrupt reports a dataset that cannot be trusted.
	ErrCorrupt = errors.New("damaged or written by another version")
)

const maxStored = 1 << 30

// Store is the directory holding downloaded datasets.
type Store struct{ Dir string }

// DefaultDir is the database directory in the user's cache.
func DefaultDir() (string, error) {
	root, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "lafke", "host-db"), nil
}

func (s Store) path(id string) string {
	// A colon is not allowed in a Windows file name.
	return filepath.Join(s.Dir, strings.NewReplacer(":", "-", "/", "-", `\`, "-").Replace(id)+".json.gz")
}

// Save replaces a dataset atomically, so a reader sees the old one or the new one.
func (s Store) Save(d Dataset) error {
	d.Schema = Schema
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.Dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	zw := gzip.NewWriter(tmp)
	err = json.NewEncoder(zw).Encode(d)
	err = errors.Join(err, zw.Close(), tmp.Close())
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path(d.ID))
}

// Load reads a dataset. The gzip checksum catches truncation and bit rot.
func (s Store) Load(id string) (Dataset, error) {
	var d Dataset
	f, err := os.Open(s.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return d, ErrMissing
	}
	if err != nil {
		return d, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return d, fmt.Errorf("%s: %w", id, ErrCorrupt)
	}
	raw, err := io.ReadAll(io.LimitReader(zr, maxStored))
	if err != nil {
		return d, fmt.Errorf("%s: %w", id, ErrCorrupt)
	}
	if json.Unmarshal(raw, &d) != nil || d.Schema != Schema || d.ID != id || d.FetchedAt.IsZero() || d.Len() == 0 {
		return Dataset{}, fmt.Errorf("%s: %w", id, ErrCorrupt)
	}
	return d, nil
}

// List returns the identifiers of the datasets that can be read.
func (s Store) List() []string {
	matches, err := filepath.Glob(filepath.Join(s.Dir, "*.json.gz"))
	if err != nil {
		return nil
	}
	var ids []string
	for _, m := range matches {
		name := strings.TrimSuffix(filepath.Base(m), ".json.gz")
		// The file name replaces the colon that separates a source from its release.
		for _, prefix := range []string{"debian", "ubuntu", "alpine", "almalinux", "rocky", "rhel", "opensuse", "osv"} {
			if rest, ok := strings.CutPrefix(name, prefix+"-"); ok {
				name = prefix + ":" + rest
				break
			}
		}
		ids = append(ids, name)
	}
	return ids
}

// Remove deletes every file the store wrote and returns how many datasets there were.
func (s Store) Remove() (int, error) {
	entries, err := os.ReadDir(s.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range entries {
		data := strings.HasSuffix(e.Name(), ".json.gz")
		if e.IsDir() || (!data && !strings.HasPrefix(e.Name(), ".tmp-")) {
			continue
		}
		if err := os.Remove(filepath.Join(s.Dir, e.Name())); err != nil {
			return n, err
		}
		if data {
			n++
		}
	}
	// Fails when something else is in the directory, which is then kept.
	_ = os.Remove(s.Dir)
	return n, nil
}
