package advisory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/klauspost/compress/gzip"
)

var (
	// ErrMissing reports a dataset that was never downloaded.
	ErrMissing = errors.New("not downloaded")
	// ErrCorrupt reports a dataset that cannot be trusted.
	ErrCorrupt = errors.New("damaged or written by another version")
	// ErrNoPrevious reports that there is no earlier copy to go back to.
	ErrNoPrevious = errors.New("no previous copy is kept")
)

const maxStored = 1 << 30

// Store is the directory holding downloaded datasets.
//
// Each dataset is a data file named after its content and a manifest that points at it.
// Replacing the manifest is the only step a reader can observe, and the data file of the
// copy before is kept, so a reader that started earlier still finishes and an update can
// be undone.
//
// The digests in a manifest detect damage and mix-ups. They do not authenticate the
// data: whoever can write to the directory can write both.
type Store struct{ Dir string }

// Input is one file a dataset was built from, as its publisher identified it.
type Input struct {
	URL      string `json:"url"`
	ETag     string `json:"etag,omitempty"`
	Modified string `json:"modified,omitempty"`
}

// Generation describes one stored copy of a dataset.
type Generation struct {
	File      string    `json:"file"`
	SHA256    string    `json:"sha256"`
	Entries   int       `json:"entries"`
	FetchedAt time.Time `json:"fetchedAt"`
	// CheckedAt is the last time the publisher confirmed nothing had changed.
	CheckedAt time.Time `json:"checkedAt,omitzero"`
	// Parser is the revision of the code that read the inputs.
	Parser int     `json:"parser,omitempty"`
	Inputs []Input `json:"inputs,omitempty"`
}

type manifest struct {
	Schema   int         `json:"schema"`
	ID       string      `json:"id"`
	Current  Generation  `json:"current"`
	Previous *Generation `json:"previous,omitempty"`
}

// DefaultDir is the database directory in the user's cache.
func DefaultDir() (string, error) {
	root, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "lafke", "host-db"), nil
}

// A colon is not allowed in a Windows file name.
func baseName(id string) string { return strings.NewReplacer(":", "-", "/", "-", `\`, "-").Replace(id) }

// legacyPath is where a version without manifests stored a dataset.
func (s Store) legacyPath(id string) string { return filepath.Join(s.Dir, baseName(id)+".json.gz") }

func (s Store) manifestPath(id string) string {
	return filepath.Join(s.Dir, baseName(id)+".manifest.json")
}

func (s Store) manifest(id string) (manifest, error) {
	var m manifest
	var raw []byte
	err := retried(func() (err error) {
		raw, err = os.ReadFile(s.manifestPath(id))
		return err
	})
	if errors.Is(err, fs.ErrNotExist) {
		return m, ErrMissing
	}
	if err != nil {
		return m, err
	}
	// A file name is taken from the manifest, so it may not lead anywhere else.
	ok := func(g Generation) bool {
		return g.File == filepath.Base(g.File) && strings.HasPrefix(g.File, baseName(id)+".") && strings.HasSuffix(g.File, ".data.gz")
	}
	if json.Unmarshal(raw, &m) != nil || m.Schema != Schema || m.ID != id || !ok(m.Current) || m.Previous != nil && !ok(*m.Previous) {
		return manifest{}, fmt.Errorf("%s: %w", id, ErrCorrupt)
	}
	return m, nil
}

// Current describes the copy of a dataset a scan reads.
func (s Store) Current(id string) (Generation, bool) {
	m, err := s.manifest(id)
	return m.Current, err == nil
}

// Previous describes the copy an update replaced, if it is still kept.
func (s Store) Previous(id string) (Generation, bool) {
	m, err := s.manifest(id)
	if err != nil || m.Previous == nil {
		return Generation{}, false
	}
	return *m.Previous, true
}

func (s Store) writeManifest(m manifest) error {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.Dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(raw)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return replace(tmp.Name(), s.manifestPath(m.ID))
}

// replace renames from over to.
func replace(from, to string) error {
	return retried(func() error { return os.Rename(from, to) })
}

// retried runs a file operation again for a moment on Windows, which neither replaces
// a file that is open nor opens one that is being replaced.
func retried(op func() error) error {
	for attempt := 0; ; attempt++ {
		err := op()
		if err == nil || errors.Is(err, fs.ErrNotExist) || runtime.GOOS != "windows" || attempt == 40 {
			return err
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// writer streams a dataset to disk, so that the records of a large source are never all
// in memory. The records come first and the rest of the dataset follows them.
type writer struct {
	file    *os.File
	digest  hash.Hash
	zip     *gzip.Writer
	records int
	err     error
	// seen is told about every record written.
	seen func(Record)
}

func (s Store) writer() (*writer, error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	file, err := os.CreateTemp(s.Dir, ".tmp-*")
	if err != nil {
		return nil, err
	}
	w := &writer{file: file, digest: sha256.New()}
	w.zip = gzip.NewWriter(io.MultiWriter(file, w.digest))
	w.write([]byte(`{"records":[`))
	return w, nil
}

func (w *writer) write(b []byte) {
	if w.err == nil {
		_, w.err = w.zip.Write(b)
	}
}

func (w *writer) record(r Record) {
	raw, err := json.Marshal(r)
	if err != nil {
		w.err = errors.Join(w.err, err)
		return
	}
	if w.records > 0 {
		w.write([]byte{','})
	}
	w.write(raw)
	w.records++
	if w.seen != nil {
		w.seen(r)
	}
}

func (w *writer) discard() {
	w.file.Close()
	os.Remove(w.file.Name())
}

// Save replaces a dataset atomically, so a reader sees the old one or the new one.
func (s Store) Save(d Dataset) error { return s.save(d, nil) }

func (s Store) save(d Dataset, inputs []Input) error {
	d.Schema = Schema
	w := d.out
	if w == nil {
		var err error
		if w, err = s.writer(); err != nil {
			return err
		}
	}
	defer w.discard()
	for _, r := range d.Records {
		w.record(r)
	}
	d.Records = nil
	rest, err := json.Marshal(d)
	if err != nil {
		return err
	}
	w.write([]byte("],"))
	w.write(rest[1:])
	if err := errors.Join(w.err, w.zip.Close(), w.file.Sync(), w.file.Close()); err != nil {
		return err
	}
	digest := hex.EncodeToString(w.digest.Sum(nil))
	next := manifest{Schema: Schema, ID: d.ID, Current: Generation{
		File: baseName(d.ID) + "." + digest[:16] + ".data.gz", SHA256: digest,
		Entries: w.records + d.others(), FetchedAt: d.FetchedAt, Parser: parserRevision, Inputs: inputs,
	}}
	old, oldErr := s.manifest(d.ID)
	if oldErr == nil {
		if old.Current.File != next.Current.File {
			next.Previous = &old.Current
		} else {
			next.Previous = old.Previous
		}
	}
	if err := replace(w.file.Name(), filepath.Join(s.Dir, next.Current.File)); err != nil {
		return err
	}
	if err := s.writeManifest(next); err != nil {
		return err
	}
	// Only the copy before the previous one is no longer needed.
	if oldErr == nil && old.Previous != nil && old.Previous.File != next.Current.File &&
		(next.Previous == nil || old.Previous.File != next.Previous.File) {
		os.Remove(filepath.Join(s.Dir, old.Previous.File))
	}
	os.Remove(s.legacyPath(d.ID))
	return nil
}

// Touch records that the publisher still serves what the current copy was built from.
func (s Store) Touch(id string, at time.Time) error {
	m, err := s.manifest(id)
	if err != nil {
		return err
	}
	m.Current.CheckedAt = at
	return s.writeManifest(m)
}

// Rollback swaps the current copy of a dataset with the previous one. The inputs of the
// restored copy are forgotten, so the next update reads the source again.
func (s Store) Rollback(id string) (Generation, error) {
	// An update running at the same time would overwrite the swap.
	unlock, err := s.Lock()
	if err != nil {
		return Generation{}, err
	}
	defer unlock()
	m, err := s.manifest(id)
	if err != nil {
		return Generation{}, err
	}
	if m.Previous == nil {
		return Generation{}, ErrNoPrevious
	}
	m.Current, *m.Previous = *m.Previous, m.Current
	m.Current.Inputs, m.Current.CheckedAt = nil, time.Time{}
	if _, err := s.load(id, m.Current, nil); err != nil {
		return Generation{}, err
	}
	return m.Current, s.writeManifest(m)
}

// Load reads a dataset.
func (s Store) Load(id string) (Dataset, error) { return s.LoadPackages(id, nil) }

// LoadPackages reads a dataset, keeping the records of the packages keep accepts, or
// every record when keep is nil. In a dataset of scores keep is asked about CVE
// identifiers. A source holds far more than one system needs, so it is filtered as it
// is read. The whole file is still read, and its digest must match the manifest.
func (s Store) LoadPackages(id string, keep func(pkg string) bool) (Dataset, error) {
	for attempt := 0; ; attempt++ {
		m, err := s.manifest(id)
		if errors.Is(err, ErrMissing) {
			return s.load(id, Generation{}, keep)
		}
		if err != nil {
			return Dataset{}, err
		}
		d, err := s.load(id, m.Current, keep)
		// An update may have removed the file between the two reads.
		if errors.Is(err, ErrMissing) && attempt == 0 {
			continue
		}
		if errors.Is(err, ErrMissing) {
			err = fmt.Errorf("%s: %w", id, ErrCorrupt)
		}
		return d, err
	}
}

// load reads one generation; the zero generation is the file without a manifest.
func (s Store) load(id string, g Generation, keep func(string) bool) (Dataset, error) {
	var d Dataset
	path := s.legacyPath(id)
	if g.File != "" {
		path = filepath.Join(s.Dir, g.File)
	}
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return d, ErrMissing
	}
	if err != nil {
		return d, err
	}
	defer f.Close()
	digest := sha256.New()
	raw := io.TeeReader(f, digest)
	zr, err := gzip.NewReader(raw)
	if err != nil {
		return d, fmt.Errorf("%s: %w", id, ErrCorrupt)
	}
	total, err := decode(io.LimitReader(zr, maxStored), &d, keep)
	if err == nil {
		_, err = io.Copy(io.Discard, raw)
	}
	if err != nil || d.Schema != Schema || d.ID != id || d.FetchedAt.IsZero() || d.Len()+total == 0 ||
		g.File != "" && hex.EncodeToString(digest.Sum(nil)) != g.SHA256 {
		return Dataset{}, fmt.Errorf("%s: %w", id, ErrCorrupt)
	}
	if g.CheckedAt.After(d.FetchedAt) {
		d.FetchedAt = g.CheckedAt
	}
	slices.SortFunc(d.Records, compareRecords)
	return d, nil
}

// decode reads a stored dataset one record at a time and returns how many entries it
// held but did not keep. Records and scores are too large to decode as a whole when
// only a few of them are needed.
func decode(r io.Reader, d *Dataset, keep func(string) bool) (int, error) {
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return 0, errors.Join(ErrCorrupt, err)
	}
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
		// Field names are matched in any case, as encoding/json matches them.
		switch strings.ToLower(name) {
		case "records":
			err = elements(dec, '[', func() error {
				var record Record
				if err := dec.Decode(&record); err != nil {
					return err
				}
				total++
				if keep == nil || keep(record.Package) {
					d.Records = append(d.Records, record)
				}
				return nil
			})
		case "scores":
			err = entries(dec, &d.Scores, &total, keep)
		case "epss":
			err = entries(dec, &d.EPSS, &total, keep)
		default:
			fields := map[string]any{"schema": &d.Schema, "id": &d.ID, "url": &d.URL, "fetchedat": &d.FetchedAt,
				"window": &d.Window, "gaps": &d.Gaps, "parts": &d.Parts, "kev": &d.KEV, "cycles": &d.Cycles, "releases": &d.Releases}
			into, known := fields[strings.ToLower(name)]
			if !known {
				into = new(json.RawMessage)
			}
			err = dec.Decode(into)
		}
		if err != nil {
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
	// Entries that were left out still show the file is not empty.
	return total - len(d.Records) - len(d.Scores) - len(d.EPSS), nil
}

// elements reads an array or object, calling next for each of its members. null is
// an empty one.
func elements(dec *json.Decoder, open json.Delim, next func() error) error {
	t, err := dec.Token()
	if err != nil || t != nil && t != open {
		return errors.Join(ErrCorrupt, err)
	}
	if t == nil {
		return nil
	}
	for dec.More() {
		if err := next(); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

// entries reads a map keyed by CVE identifier, keeping the entries keep accepts.
func entries[V any](dec *json.Decoder, into *map[string]V, total *int, keep func(string) bool) error {
	return elements(dec, '{', func() error {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		id, ok := key.(string)
		if !ok {
			return ErrCorrupt
		}
		var value V
		if err := dec.Decode(&value); err != nil {
			return err
		}
		*total++
		if keep == nil || keep(id) {
			if *into == nil {
				*into = map[string]V{}
			}
			(*into)[id] = value
		}
		return nil
	})
}

// List returns the identifiers of the datasets that are stored.
func (s Store) List() []string {
	var ids []string
	add := func(pattern string, identify func(string) string) {
		matches, err := filepath.Glob(filepath.Join(s.Dir, pattern))
		if err != nil {
			return
		}
		for _, m := range matches {
			if id := identify(m); id != "" && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	add("*.manifest.json", func(path string) string {
		var m manifest
		raw, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(raw, &m) != nil || filepath.Base(s.manifestPath(m.ID)) != filepath.Base(path) {
			return ""
		}
		return m.ID
	})
	add("*.json.gz", func(path string) string {
		name := strings.TrimSuffix(filepath.Base(path), ".json.gz")
		// The file name replaces the colon that separates a source from its release.
		for _, prefix := range []string{"debian", "ubuntu", "alpine", "almalinux", "rocky", "rhel", "opensuse", "osv"} {
			if rest, ok := strings.CutPrefix(name, prefix+"-"); ok {
				return prefix + ":" + rest
			}
		}
		return name
	})
	slices.Sort(ids)
	return ids
}

// Remove deletes every file the store wrote and returns how many datasets there were.
func (s Store) Remove() (int, error) {
	unlock, err := s.Lock()
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n := len(s.List())
	files, err := os.ReadDir(s.Dir)
	if err != nil {
		unlock()
		return 0, err
	}
	for _, e := range files {
		name := e.Name()
		ours := strings.HasSuffix(name, ".json.gz") || strings.HasSuffix(name, ".data.gz") ||
			strings.HasSuffix(name, ".manifest.json") || strings.HasPrefix(name, ".tmp-")
		if e.IsDir() || !ours {
			continue
		}
		if err := os.Remove(filepath.Join(s.Dir, name)); err != nil {
			unlock()
			return 0, err
		}
	}
	unlock()
	os.Remove(filepath.Join(s.Dir, lockName))
	// Fails when something else is in the directory, which is then kept.
	_ = os.Remove(s.Dir)
	return n, nil
}

const lockName = ".lock"

// ErrLocked reports that another process is changing the store.
var ErrLocked = errors.New("another lafke process is updating the database")

// Lock keeps other writers out until the returned function is called. Readers need no
// lock. The store directory must exist.
func (s Store) Lock() (func(), error) {
	f, err := os.OpenFile(filepath.Join(s.Dir, lockName), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		f.Close()
		return nil, ErrLocked
	}
	return func() { f.Close() }, nil
}

// Sweep removes what an interrupted update left behind. The caller holds the lock.
func (s Store) Sweep() {
	files, err := os.ReadDir(s.Dir)
	if err != nil {
		return
	}
	kept := map[string]bool{}
	unreadable := false
	for _, id := range s.List() {
		m, err := s.manifest(id)
		if errors.Is(err, ErrMissing) {
			continue
		}
		if err != nil {
			unreadable = true
			continue
		}
		kept[m.Current.File] = true
		if m.Previous != nil {
			kept[m.Previous.File] = true
		}
	}
	for _, e := range files {
		name := e.Name()
		if strings.HasPrefix(name, ".tmp-") || !unreadable && strings.HasSuffix(name, ".data.gz") && !kept[name] {
			os.Remove(filepath.Join(s.Dir, name))
		}
	}
}
