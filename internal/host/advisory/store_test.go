package advisory_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lafke/lafke/internal/host/advisory"
)

func kevDataset(at time.Time, ids ...string) advisory.Dataset {
	return advisory.Dataset{ID: "kev", FetchedAt: at, KEV: ids}
}

func TestStoreKeepsOnePreviousCopyAndRollsBack(t *testing.T) {
	store := advisory.Store{Dir: t.TempDir()}
	if err := store.Save(kevDataset(now, "CVE-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Rollback("kev"); !errors.Is(err, advisory.ErrNoPrevious) {
		t.Fatalf("rollback of the only copy: %v", err)
	}
	for i := 2; i <= 3; i++ {
		if err := store.Save(kevDataset(now, "CVE-"+strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
	if files, _ := filepath.Glob(filepath.Join(store.Dir, "*.data.gz")); len(files) != 2 {
		t.Fatalf("want the current and the previous copy, got %v", files)
	}
	if _, err := store.Rollback("kev"); err != nil {
		t.Fatal(err)
	}
	if d, err := store.Load("kev"); err != nil || d.KEV[0] != "CVE-2" {
		t.Fatalf("%v %v", d.KEV, err)
	}
	// A damaged previous copy is not put back.
	previous, _ := store.Previous("kev")
	if err := os.WriteFile(filepath.Join(store.Dir, previous.File), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Rollback("kev"); !errors.Is(err, advisory.ErrCorrupt) {
		t.Fatalf("rollback to damage: %v", err)
	}
	if d, err := store.Load("kev"); err != nil || d.KEV[0] != "CVE-2" {
		t.Fatalf("the current copy must stay: %v %v", d.KEV, err)
	}
}

// Windows does not replace a file that is open, so a rollback waits for its reader.
func TestRollbackWaitsForAReader(t *testing.T) {
	store := advisory.Store{Dir: t.TempDir()}
	for _, cve := range []string{"CVE-1", "CVE-2"} {
		if err := store.Save(kevDataset(now, cve)); err != nil {
			t.Fatal(err)
		}
	}
	reader, err := os.Open(filepath.Join(store.Dir, "kev.manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	released := time.AfterFunc(200*time.Millisecond, func() { reader.Close() })
	defer released.Stop()
	if _, err := store.Rollback("kev"); err != nil {
		t.Fatal(err)
	}
	if d, err := store.Load("kev"); err != nil || d.KEV[0] != "CVE-1" {
		t.Fatalf("%v %v", d.KEV, err)
	}
}

func TestAManifestCannotPointOutsideTheStore(t *testing.T) {
	store := advisory.Store{Dir: t.TempDir()}
	manifest := `{"schema":1,"id":"kev","current":{"file":"../../etc/passwd","sha256":"00"}}`
	if err := os.WriteFile(filepath.Join(store.Dir, "kev.manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load("kev"); !errors.Is(err, advisory.ErrCorrupt) {
		t.Fatal(err)
	}
}

func TestOnlyOneProcessUpdatesAStore(t *testing.T) {
	store := advisory.Store{Dir: t.TempDir()}
	unlock, err := store.Lock()
	if err != nil {
		t.Fatal(err)
	}
	r := advisory.Update(context.Background(), fetcher(&feeds{}), store, []string{"kev"}, nil)
	if !errors.Is(r[0].Err, advisory.ErrLocked) {
		t.Fatalf("%+v", r)
	}
	unlock()
	unlock, err = store.Lock()
	if err != nil {
		t.Fatal(err)
	}
	unlock()
}

// validated serves one body with an entity tag and answers conditional requests.
type validated struct {
	body, etag, modified string
	gets, heads          int
}

func (v *validated) RoundTrip(r *http.Request) (*http.Response, error) {
	res := &http.Response{Request: r, Header: http.Header{}, StatusCode: http.StatusOK}
	res.Header.Set("ETag", v.etag)
	res.Header.Set("Last-Modified", v.modified)
	body := v.body
	if r.Method == http.MethodHead {
		v.heads++
		body = ""
		if r.Header.Get("If-None-Match") == v.etag {
			res.StatusCode = http.StatusNotModified
		}
	} else {
		v.gets++
	}
	res.Body = io.NopCloser(strings.NewReader(body))
	return res, nil
}

func kevBody(n int) string {
	var rows []string
	for i := range n {
		rows = append(rows, `{"cveID":"CVE-2026-`+strconv.Itoa(1000+i)+`"}`)
	}
	return `{"vulnerabilities":[` + strings.Join(rows, ",") + `]}`
}

func TestUpdateRereadsOnlyWhatChangedAndRefusesAShrunkOrOlderFeed(t *testing.T) {
	store := advisory.Store{Dir: t.TempDir()}
	feed := &validated{body: kevBody(200), etag: `"a"`, modified: "Sun, 27 Dec 2026 00:00:00 GMT"}
	update := func(accept bool) advisory.Result {
		f := advisory.NewFetcher()
		f.HTTP, f.Now, f.AcceptShrink = &http.Client{Transport: feed}, func() time.Time { return now }, accept
		return advisory.Update(context.Background(), f, store, []string{"kev"}, nil)[0]
	}
	if r := update(false); r.Err != nil || r.Unchanged || r.Entries != 200 {
		t.Fatalf("first: %+v", r)
	}
	if r := update(false); r.Err != nil || !r.Unchanged || r.Entries != 200 || feed.gets != 1 || feed.heads != 1 {
		t.Fatalf("unchanged: %+v, %d reads", r, feed.gets)
	}
	feed.body, feed.etag = kevBody(10), `"b"`
	if r := update(false); r.Err == nil || !strings.Contains(r.Err.Error(), "lost most of its entries") {
		t.Fatalf("shrunk: %+v", r)
	}
	feed.body, feed.etag, feed.modified = kevBody(201), `"c"`, "Mon, 30 Nov 2026 00:00:00 GMT"
	if r := update(false); r.Err == nil || !strings.Contains(r.Err.Error(), "older than the stored copy") {
		t.Fatalf("rewound: %+v", r)
	}
	if d, err := store.Load("kev"); err != nil || len(d.KEV) != 200 {
		t.Fatalf("the copy must survive: %d %v", len(d.KEV), err)
	}
	if r := update(true); r.Err != nil || r.Entries != 201 {
		t.Fatalf("accepted: %+v", r)
	}
	if left, _ := filepath.Glob(filepath.Join(store.Dir, ".tmp-*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

// cutting drops the connection half way and then serves the rest of the same file.
type cutting struct {
	body   string
	ranges []string
}

func (c *cutting) RoundTrip(r *http.Request) (*http.Response, error) {
	res := &http.Response{Request: r, Header: http.Header{}, StatusCode: http.StatusOK}
	res.Header.Set("ETag", `"a"`)
	res.Header.Set("Accept-Ranges", "bytes")
	if from, ok := strings.CutPrefix(r.Header.Get("Range"), "bytes="); ok {
		c.ranges = append(c.ranges, from)
		n, _ := strconv.Atoi(strings.TrimSuffix(from, "-"))
		res.StatusCode = http.StatusPartialContent
		res.Header.Set("Content-Range", "bytes "+strconv.Itoa(n)+"-/*")
		res.Body = io.NopCloser(strings.NewReader(c.body[n:]))
		return res, nil
	}
	res.Body = io.NopCloser(io.MultiReader(strings.NewReader(c.body[:len(c.body)/2]), failing{}))
	return res, nil
}

type failing struct{}

func (failing) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestAnInterruptedDownloadContinues(t *testing.T) {
	transport := &cutting{body: kevBody(20)}
	f := advisory.NewFetcher()
	f.HTTP, f.RetryDelay = &http.Client{Transport: transport}, time.Millisecond
	d, err := f.Fetch(context.Background(), "kev", nil)
	if err != nil || len(d.KEV) != 20 || len(transport.ranges) != 1 {
		t.Fatalf("%d %v %v", len(d.KEV), transport.ranges, err)
	}
}

// A scan may read while an update replaces the copy. It gets one or the other.
func TestAStoreIsReadableWhileItIsReplaced(t *testing.T) {
	store := advisory.Store{Dir: t.TempDir()}
	dataset := func(i int) advisory.Dataset {
		return advisory.Dataset{ID: "kev", FetchedAt: time.Unix(int64(1000+i), 0), KEV: []string{"CVE-1"}}
	}
	if err := store.Save(dataset(0)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error)
	go func() {
		var err error
		for i := 1; i <= 50 && err == nil; i++ {
			err = store.Save(dataset(i))
		}
		done <- err
	}()
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			return
		default:
		}
		// Falling two copies behind in one read is possible only with no pause at all.
		if d, err := store.Load("kev"); err != nil && !errors.Is(err, advisory.ErrCorrupt) || err == nil && len(d.KEV) != 1 {
			t.Errorf("%+v %v", d, err)
			<-done
			return
		}
	}
}
