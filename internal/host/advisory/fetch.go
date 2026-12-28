package advisory

import (
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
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
	// stale collects, for the dataset being fetched, the exports their publisher has
	// stopped rebuilding.
	stale []string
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

// download saves a response to a temporary file, which the caller removes.
func (f *Fetcher) download(ctx context.Context, method, url string, body []byte) (*os.File, error) {
	var last error
	for attempt := range attempts {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * f.RetryDelay):
			}
		}
		file, retry, err := f.try(ctx, method, url, body)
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

func (f *Fetcher) try(ctx context.Context, method, url string, body []byte) (*os.File, bool, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", "lafke")
	// Microsoft answers with XML unless JSON is the only type asked for.
	accept := "*/*"
	if strings.HasPrefix(url, msrcPrefix) {
		accept = "application/json"
	}
	req.Header.Set("Accept", accept)
	res, err := f.HTTP.Do(req)
	if err != nil {
		return nil, true, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, res.StatusCode >= 500 || res.StatusCode == http.StatusTooManyRequests, fmt.Errorf("unexpected status %s", res.Status)
	}
	tmp, err := os.CreateTemp("", "lafke-feed-*")
	if err != nil {
		return nil, false, err
	}
	limit := int64(maxDownload)
	if strings.HasPrefix(url, cveAssetPrefix) {
		limit = maxCVEArchive
	}
	if url == ubuntuExport {
		limit = maxUbuntuArchive
	}
	if built, err := http.ParseTime(res.Header.Get("Last-Modified")); err == nil &&
		strings.HasPrefix(url, osvBucket) && f.Now().Sub(built) > staleExport {
		f.stale = append(f.stale, fmt.Sprintf("%s was last built on %s; later advisories are missing", url, built.UTC().Format(time.DateOnly)))
	}
	n, err := io.Copy(tmp, io.LimitReader(res.Body, limit+1))
	if err == nil && n > limit {
		err = errors.New("response too large")
	}
	if err == nil {
		_, err = tmp.Seek(0, io.SeekStart)
	}
	if err != nil {
		discard(tmp)
		return nil, true, err
	}
	return tmp, false, nil
}

func discard(f *os.File) {
	f.Close()
	os.Remove(f.Name())
}

// reading downloads url and hands the body to read, decompressing a .gz file.
func (f *Fetcher) reading(ctx context.Context, url string, read func(io.Reader) error) error {
	file, err := f.download(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	defer discard(file)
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

// zipped downloads a zip and calls read for every entry whose name keep accepts.
func (f *Fetcher) zipped(ctx context.Context, url string, keep func(string) bool, read func([]byte) error) error {
	file, err := f.download(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	defer discard(file)
	info, err := file.Stat()
	if err != nil {
		return err
	}
	z, err := zip.NewReader(file, info.Size())
	if err != nil {
		return fmt.Errorf("%s: %w", url, err)
	}
	for _, entry := range z.File {
		if !keep(entry.Name) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		r, err := entry.Open()
		if err != nil {
			return fmt.Errorf("%s: %s: %w", url, entry.Name, err)
		}
		raw, err := io.ReadAll(bounded(r, maxEntry))
		r.Close()
		if err == nil {
			err = read(raw)
		}
		if err != nil {
			return fmt.Errorf("%s: %s: %w", url, entry.Name, err)
		}
	}
	return nil
}
