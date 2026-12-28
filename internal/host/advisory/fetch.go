package advisory

import (
	"archive/zip"
	"bytes"
	"cmp"
	"compress/bzip2"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/klauspost/compress/flate"
	"github.com/klauspost/compress/gzip"
)

const (
	maxDownload = 1 << 30
	maxEntry    = 64 << 20
	maxExpanded = 4 << 30
	attempts    = 3
)

// Fetcher downloads from the vendors' public feeds.
type Fetcher struct {
	// HTTP is replaced in tests. Its redirects are restricted to the same host.
	HTTP *http.Client
	Now  func() time.Time
	// RetryDelay is the pause before a second attempt.
	RetryDelay time.Duration
	// Previous returns the stored copy of a dataset, so unchanged parts of it need
	// not be downloaded again.
	Previous func(id string) (Dataset, bool)
	// Dir holds temporary files; empty means the system's.
	Dir string
	// AcceptShrink keeps a copy that lost most of its entries, which is otherwise
	// refused as a broken feed or a rewound one.
	AcceptShrink bool
	// stale collects, for the dataset being fetched, the exports their publisher has
	// stopped rebuilding.
	stale []string
	// inputs collects what the dataset being fetched was read from.
	inputs []Input
	// sink receives its records, when they are written as they are read.
	sink *writer
	// cache holds what this update has downloaded, by URL.
	cache map[string]cached
}

type cached struct {
	path  string
	input Input
	built time.Time
}

// staleExport is how old an OSV export may be before it is reported. The busy ones
// are rebuilt daily.
const staleExport = 30 * 24 * time.Hour

func NewFetcher() *Fetcher {
	return &Fetcher{
		HTTP: &http.Client{Timeout: 15 * time.Minute, CheckRedirect: sameHost},
		Now:  time.Now, RetryDelay: time.Second,
	}
}

// GitHub serves release assets from its own content hosts.
var assetHosts = []string{"release-assets.githubusercontent.com", "objects.githubusercontent.com"}

func sameHost(req *http.Request, via []*http.Request) error {
	asset := len(via) > 0 && via[0].URL.Host == "github.com" && slices.Contains(assetHosts, req.URL.Host)
	if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host && !asset {
		return fmt.Errorf("refusing redirect to %s", req.URL.Redacted())
	}
	return nil
}

// download returns a response saved to a temporary file, which the caller releases.
// Within one update the same file is downloaded once, however many datasets read it.
func (f *Fetcher) download(ctx context.Context, method, url string, body []byte) (*os.File, error) {
	if c, ok := f.cache[url]; ok && method == http.MethodGet {
		file, err := os.Open(c.path)
		if err != nil {
			return nil, err
		}
		f.note(c.input, c.built)
		return file, nil
	}
	var last error
	part := &partial{}
	defer part.discard()
	for attempt := range attempts {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * f.RetryDelay):
			}
		}
		file, retry, err := f.try(ctx, method, url, body, part)
		if err == nil {
			return file, nil
		}
		last = err
		if !retry {
			break
		}
	}
	return nil, fmt.Errorf("download %s: %w", url, last)
}

// partial is what an interrupted download left, which the next attempt may continue.
type partial struct {
	file      *os.File
	size      int64
	validator string
}

func (p *partial) discard() {
	if p.file != nil {
		discard(p.file)
		p.file = nil
	}
}

func (f *Fetcher) request(ctx context.Context, method, url string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "lafke")
	// Microsoft answers with XML unless JSON is the only type asked for.
	accept := "*/*"
	if strings.HasPrefix(url, msrcPrefix) {
		accept = "application/json"
	}
	req.Header.Set("Accept", accept)
	return req, nil
}

func (f *Fetcher) try(ctx context.Context, method, url string, body []byte, part *partial) (*os.File, bool, error) {
	req, err := f.request(ctx, method, url, body)
	if err != nil {
		return nil, false, err
	}
	// A strong validator proves that the rest belongs to the same file.
	if part.file != nil && part.validator != "" {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", part.size))
		req.Header.Set("If-Range", part.validator)
		req.Header.Set("Accept-Encoding", "identity")
	}
	res, err := f.HTTP.Do(req)
	if err != nil {
		return nil, true, err
	}
	defer res.Body.Close()
	resumed := res.StatusCode == http.StatusPartialContent && part.file != nil && req.Header.Get("Range") != "" &&
		strings.HasPrefix(res.Header.Get("Content-Range"), fmt.Sprintf("bytes %d-", part.size))
	if res.StatusCode != http.StatusOK && !resumed {
		return nil, res.StatusCode >= 500 || res.StatusCode == http.StatusTooManyRequests, fmt.Errorf("unexpected status %s", res.Status)
	}
	if !resumed {
		part.discard()
		tmp, err := os.CreateTemp(f.Dir, ".tmp-feed-*")
		if err != nil {
			return nil, false, err
		}
		part.file, part.size, part.validator = tmp, 0, ""
		if etag := res.Header.Get("ETag"); method == http.MethodGet && !res.Uncompressed &&
			res.Header.Get("Accept-Ranges") == "bytes" && !strings.HasPrefix(etag, "W/") {
			part.validator = etag
		}
	}
	limit := int64(maxDownload)
	switch {
	case strings.HasPrefix(url, cveAssetPrefix):
		limit = maxCVEArchive
	case url == ubuntuExport:
		limit = maxUbuntuArchive
	case strings.HasPrefix(url, redHatVEXURL) && strings.HasSuffix(url, ".tar.zst"):
		limit = maxVEXArchive
	}
	n, err := io.Copy(part.file, io.LimitReader(res.Body, limit-part.size+1))
	part.size += n
	if err == nil && part.size > limit {
		return nil, false, errors.New("response too large")
	}
	if err == nil {
		_, err = part.file.Seek(0, io.SeekStart)
	}
	if err != nil {
		return nil, true, err
	}
	tmp := part.file
	part.file = nil
	input := Input{URL: url, ETag: res.Header.Get("ETag"), Modified: res.Header.Get("Last-Modified")}
	built, _ := http.ParseTime(input.Modified)
	if method == http.MethodGet {
		f.note(input, built)
		if f.cache != nil {
			f.cache[url] = cached{path: tmp.Name(), input: input, built: built}
		}
	}
	return tmp, false, nil
}

// note records what a dataset was read from.
func (f *Fetcher) note(input Input, built time.Time) {
	f.inputs = append(f.inputs, input)
	if !built.IsZero() && strings.HasPrefix(input.URL, osvBucket) && f.Now().Sub(built) > staleExport {
		f.stale = append(f.stale, fmt.Sprintf("%s was last built on %s; later advisories are missing", input.URL, built.UTC().Format(time.DateOnly)))
	}
}

// unchanged asks each publisher whether what a dataset was built from is still what it
// serves. A file that did change is kept for the read that follows.
func (f *Fetcher) unchanged(ctx context.Context, inputs []Input) bool {
	if len(inputs) == 0 {
		return false
	}
	for _, in := range inputs {
		if in.ETag == "" && in.Modified == "" {
			return false
		}
		built, err := http.ParseTime(in.Modified)
		// An export that has stopped being rebuilt is read again, to report it.
		if err == nil && strings.HasPrefix(in.URL, osvBucket) && f.Now().Sub(built) > staleExport {
			return false
		}
		if c, ok := f.cache[in.URL]; ok {
			if c.input.ETag != in.ETag || c.input.ETag == "" && c.input.Modified != in.Modified {
				return false
			}
			continue
		}
		req, err := f.request(ctx, http.MethodHead, in.URL, nil)
		if err != nil {
			return false
		}
		if in.ETag != "" {
			req.Header.Set("If-None-Match", in.ETag)
		} else {
			req.Header.Set("If-Modified-Since", in.Modified)
		}
		res, err := f.HTTP.Do(req)
		if err != nil {
			return false
		}
		res.Body.Close()
		same := res.StatusCode == http.StatusNotModified ||
			res.StatusCode == http.StatusOK && in.ETag != "" && res.Header.Get("ETag") == in.ETag
		if !same {
			return false
		}
	}
	return true
}

func discard(f *os.File) {
	f.Close()
	os.Remove(f.Name())
}

// release closes a downloaded file, and removes it unless another dataset may read it.
func (f *Fetcher) release(file *os.File) {
	for _, c := range f.cache {
		if c.path == file.Name() {
			file.Close()
			return
		}
	}
	discard(file)
}

// close removes what the cache holds.
func (f *Fetcher) close() {
	for _, c := range f.cache {
		os.Remove(c.path)
	}
	f.cache = nil
}

// reading downloads url and hands the body to read, decompressing a .gz file.
func (f *Fetcher) reading(ctx context.Context, url string, read func(io.Reader) error) error {
	file, err := f.download(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	defer f.release(file)
	var r io.Reader = file
	if strings.HasSuffix(url, ".bz2") {
		r = bounded(bzip2.NewReader(file), maxExpanded)
	}
	if strings.HasSuffix(url, ".gz") {
		zr, err := gzip.NewReader(file)
		if err != nil {
			return fmt.Errorf("%s: %w", url, err)
		}
		r = bounded(zr, maxDownload)
	}
	if err := read(r); err != nil {
		return fmt.Errorf("%s: %w", url, err)
	}
	return nil
}

var errTooLarge = errors.New("the feed is larger than the size limit")

// bounded reads at most limit bytes and then fails. A feed that is cut off in
// silence would look complete and leave advisories out.
func bounded(r io.Reader, limit int64) io.Reader { return &boundedReader{r, limit} }

type boundedReader struct {
	r    io.Reader
	left int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.left < 0 {
		return 0, errTooLarge
	}
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.r.Read(p)
	if b.left -= int64(n); b.left < 0 {
		return n - 1, errTooLarge
	}
	return n, err
}

func (f *Fetcher) json(ctx context.Context, url string, into any) error {
	return f.reading(ctx, url, func(r io.Reader) error { return json.NewDecoder(r).Decode(into) })
}

// zipped downloads a zip, parses every entry whose name keep accepts, and passes the
// results to collect. Entries are parsed on several processors and collected in the
// order they appear.
func zipped[T any](ctx context.Context, f *Fetcher, url string, keep func(string) bool, parse func([]byte) (T, error), collect func(T) error) error {
	file, err := f.download(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	defer f.release(file)
	info, err := file.Stat()
	if err != nil {
		return err
	}
	z, err := zip.NewReader(file, info.Size())
	if err != nil {
		return fmt.Errorf("%s: %w", url, err)
	}
	z.RegisterDecompressor(zip.Deflate, func(r io.Reader) io.ReadCloser { return flate.NewReader(r) })

	type parsed struct {
		value T
		err   error
	}
	workers := min(runtime.GOMAXPROCS(0), 8)
	// The look-ahead lets the others go on while one large entry is read.
	pending := make(chan chan parsed, 8*workers)
	busy := make(chan struct{}, workers)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		defer close(pending)
		for _, entry := range z.File {
			if !keep(entry.Name) {
				continue
			}
			done := make(chan parsed, 1)
			select {
			case busy <- struct{}{}:
			case <-ctx.Done():
				return
			}
			select {
			case pending <- done:
			case <-ctx.Done():
				return
			}
			go func() {
				defer func() { <-busy }()
				value, err := readEntry(entry, parse)
				if err != nil {
					err = fmt.Errorf("%s: %s: %w", url, entry.Name, err)
				}
				done <- parsed{value, err}
			}()
		}
	}()
	// Draining keeps the file open until every worker has finished with it.
	var first error
	for done := range pending {
		p := <-done
		if first == nil {
			if first = p.err; first == nil {
				first = collect(p.value)
			}
			if first != nil {
				cancel()
			}
		}
	}
	return cmp.Or(first, ctx.Err())
}

func readEntry[T any](entry *zip.File, parse func([]byte) (T, error)) (value T, err error) {
	r, err := entry.Open()
	if err != nil {
		return value, err
	}
	defer r.Close()
	buf := bytes.NewBuffer(make([]byte, 0, min(entry.UncompressedSize64+bytes.MinRead, maxEntry)))
	if _, err := buf.ReadFrom(bounded(r, maxEntry)); err != nil {
		return value, err
	}
	return parse(buf.Bytes())
}

// keySet remembers which combinations were seen without keeping their strings.
type keySet map[[sha256.Size / 2]byte]struct{}

// add reports whether the combination is new.
func (s keySet) add(parts ...string) bool {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	key := [sha256.Size / 2]byte(sum[:])
	if _, ok := s[key]; ok {
		return false
	}
	s[key] = struct{}{}
	return true
}
