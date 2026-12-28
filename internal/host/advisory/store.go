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

// Load reads a dataset.
func (s Store) Load(id string) (Dataset, error) { return s.LoadPackages(id, nil) }

// LoadPackages reads a dataset, keeping the records of the packages keep accepts, or
// every record when keep is nil. A distribution's records are far larger than what one
// system needs, so they are filtered as they are read. The whole file is still read,
// and the gzip checksum catches truncation and bit rot.
func (s Store) LoadPackages(id string, keep func(pkg string) bool) (Dataset, error) {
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
	total, err := decode(io.LimitReader(zr, maxStored), &d, keep)
	if err != nil || d.Schema != Schema || d.ID != id || d.FetchedAt.IsZero() || d.Len()+total == 0 {
		return Dataset{}, fmt.Errorf("%s: %w", id, ErrCorrupt)
	}
	return d, nil
}

// decode reads a stored dataset one record at a time and returns how many records it
// held, kept or not. The records are the one part too large to decode as a whole.
func decode(r io.Reader, d *Dataset, keep func(string) bool) (int, error) {
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return 0, errors.Join(ErrCorrupt, err)
	}
	rest := map[string]json.RawMessage{}
	total := 0
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return 0, err
		}
		name, ok := key.(string)
		if !ok {
			return 0, ErrCorrupt
		}
		// encoding/json matches field names in any case, so the records must be
		// recognized the same way or a differently spelled key escapes the filter.
		if !strings.EqualFold(name, "records") {
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return 0, err
			}
			rest[name] = raw
			continue
		}
		t, err := dec.Token()
		if err != nil || t != json.Delim('[') && t != nil {
			return 0, errors.Join(ErrCorrupt, err)
		}
		if t == nil {
			continue
		}
		var record Record
		for dec.More() {
			record = Record{}
			if err := dec.Decode(&record); err != nil {
				return 0, err
			}
			total++
			if keep == nil || keep(record.Package) {
				d.Records = append(d.Records, record)
			}
		}
		if _, err := dec.Token(); err != nil {
			return 0, err
		}
	}
	if _, err := dec.Token(); err != nil {
		return 0, err
	}
	// Nothing may follow, and reaching the end checks the checksum.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return 0, errors.Join(ErrCorrupt, err)
	}
	others, err := json.Marshal(rest)
	if err != nil {
		return 0, err
	}
	return total, json.Unmarshal(others, d)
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
