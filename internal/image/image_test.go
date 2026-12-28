package image_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/advisory"
	"github.com/lafke/lafke/internal/image"
)

func tarOf(t testing.TB, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		body := files[name]
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func gzipped(b []byte) []byte {
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	z.Write(b)
	z.Close()
	return buf.Bytes()
}

func zstded(b []byte) []byte {
	w, _ := zstd.NewWriter(nil)
	return w.EncodeAll(b, nil)
}

func doc(v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return raw
}

type object = map[string]any

const dpkgStatus = "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.5.1-1\n\n" +
	"Package: python3-demo\nStatus: install ok installed\nArchitecture: all\nVersion: 1.0-1\n"

// baseLayers is a small Debian image: a package database, a Python package that a
// Debian package owns, one that pip installed, and a secret a later layer deletes.
func baseLayers(t testing.TB) [][]byte {
	return [][]byte{
		tarOf(t, map[string]string{
			"etc/os-release":                                                    "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n",
			"var/lib/dpkg/status":                                               dpkgStatus,
			"var/lib/dpkg/info/python3-demo.list":                               "/usr/lib/python3/dist-packages/demo-1.0.dist-info/METADATA\n",
			"usr/lib/python3/dist-packages/demo-1.0.dist-info/METADATA":         "Name: demo\nVersion: 1.0\n",
			"usr/local/lib/python3/site-packages/pipped-2.0.dist-info/METADATA": "Name: pipped\nVersion: 2.0\n",
			"usr/local/lib/python3/site-packages/gone-1.0.dist-info/METADATA":   "Name: gone\nVersion: 1.0\n",
			"app/.env": "TOKEN=in-an-earlier-layer\n",
		}),
		tarOf(t, map[string]string{
			"app/.wh..env": "",
			"usr/local/lib/python3/site-packages/.wh.gone-1.0.dist-info": "",
		}),
	}
}

// built is an image as blobs by digest, with its manifest.
type built struct {
	blobs    map[string][]byte
	manifest []byte
}

func build(t testing.TB, arch string, layers [][]byte, compress func([]byte) []byte) built {
	t.Helper()
	b := built{blobs: map[string][]byte{}}
	add := func(body []byte) object {
		b.blobs[digest(body)] = body
		return object{"digest": digest(body), "size": len(body)}
	}
	var diffIDs []string
	var descriptors []object
	for _, l := range layers {
		diffIDs = append(diffIDs, digest(l))
		descriptors = append(descriptors, add(compress(l)))
	}
	config := doc(object{"os": "linux", "architecture": arch,
		"config":  object{"Env": []string{"DB_PASSWORD=hunter2", "TOKEN_FILE=/run/secrets/token"}, "ExposedPorts": object{"22/tcp": object{}}},
		"rootfs":  object{"diff_ids": diffIDs},
		"history": []object{{"created_by": "RUN API_KEY=abcdef123456 ./build"}}})
	b.manifest = doc(object{"config": add(config), "layers": descriptors})
	b.blobs[digest(b.manifest)] = b.manifest
	return b
}

func ociFiles(t testing.TB, images map[string]built) map[string]string {
	files := map[string]string{"oci-layout": `{"imageLayoutVersion":"1.0.0"}`}
	var manifests []object
	for _, arch := range slices.Sorted(maps.Keys(images)) {
		b := images[arch]
		for d, body := range b.blobs {
			files["blobs/sha256/"+d[len("sha256:"):]] = string(body)
		}
		manifests = append(manifests, object{"digest": digest(b.manifest), "size": len(b.manifest),
			"platform": object{"os": "linux", "architecture": arch}})
	}
	files["index.json"] = string(doc(object{"manifests": manifests}))
	return files
}

func save(t testing.TB, name string, body []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func scanSecrets(names []string, contents [][]byte) [][]finding.Finding {
	out := make([][]finding.Finding, len(names))
	for i := range names {
		if bytes.Contains(contents[i], []byte("TOKEN=")) {
			out[i] = []finding.Finding{{ID: "sast:secret", Severity: finding.SeverityHigh, Title: "Secret", Subject: "file:" + names[i]}}
		}
	}
	return out
}

func options() image.Options {
	return image.Options{Now: time.Now().UTC(), Secrets: scanSecrets,
		Load: func(string, func(string) bool) (advisory.Dataset, error) {
			return advisory.Dataset{}, advisory.ErrMissing
		}}
}

// summary lists the components and the findings other than the data that is missing.
func summary(t *testing.T, img *image.Image) (components, ids []string) {
	t.Helper()
	report, inv, err := image.Analyze(context.Background(), img, options())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range inv.Components {
		components = append(components, c.Name+"@"+c.Version)
	}
	for _, f := range report.Findings {
		if !strings.HasPrefix(f.ID, "container:unchecked") && !strings.HasPrefix(f.ID, "container:scan-") {
			ids = append(ids, f.ID+" "+f.Subject)
		}
		if strings.Contains(f.Detail+f.Title+f.Subject, "hunter2") {
			t.Errorf("a secret value is in the report: %+v", f)
		}
	}
	slices.Sort(components)
	slices.Sort(ids)
	return components, ids
}

var wantComponents = []string{"openssl@3.5.1-1", "pipped@2.0", "python3-demo@1.0-1"}

var wantFindings = []string{
	"container:env-secret image:config:env:DB_PASSWORD",
	"container:history-secret image:history:0:API_KEY",
	"container:root-user image:config:user",
	"container:ssh-port image:config:port:22",
	"sast:secret:removed-layer file:app/.env",
}

func TestArchives(t *testing.T) {
	ctx := context.Background()
	oci := build(t, "amd64", baseLayers(t), gzipped)
	files := ociFiles(t, map[string]built{"amd64": oci})

	layout := t.TempDir()
	for name, body := range files {
		p := filepath.Join(layout, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	docker := map[string]string{}
	layers := baseLayers(t)
	config := doc(object{"os": "linux", "architecture": "amd64", "config": object{"Env": []string{"DB_PASSWORD=hunter2"}, "ExposedPorts": object{"22/tcp": object{}}},
		"rootfs": object{"diff_ids": []string{digest(layers[0]), digest(layers[1])}}, "history": []object{{"created_by": "RUN API_KEY=abcdef123456 ./build"}}})
	name := digest(config)[len("sha256:"):] + ".json"
	docker[name] = string(config)
	docker["a/layer.tar"], docker["b/layer.tar"] = string(layers[0]), string(layers[1])
	docker["manifest.json"] = string(doc([]object{{"Config": name, "RepoTags": []string{"demo:latest"}, "Layers": []string{"a/layer.tar", "b/layer.tar"}}}))

	for label, target := range map[string]string{
		"oci layout":  layout,
		"oci archive": save(t, "oci.tar", tarOf(t, files)),
		"oci tar.gz":  save(t, "oci.tar.gz", gzipped(tarOf(t, files))),
		"zstd layers": save(t, "zstd.tar", tarOf(t, ociFiles(t, map[string]built{"amd64": build(t, "amd64", baseLayers(t), zstded)}))),
		"docker":      save(t, "docker.tar", tarOf(t, docker)),
	} {
		img, err := image.Open(ctx, target, "")
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		components, ids := summary(t, img)
		img.Close()
		if !slices.Equal(components, wantComponents) {
			t.Errorf("%s: components %q, want %q", label, components, wantComponents)
		}
		if !slices.Equal(ids, wantFindings) {
			t.Errorf("%s: findings %q, want %q", label, ids, wantFindings)
		}
	}
}

func TestPlatforms(t *testing.T) {
	ctx := context.Background()
	archive := save(t, "multi.tar", tarOf(t, ociFiles(t, map[string]built{
		"amd64": build(t, "amd64", baseLayers(t), gzipped),
		"arm64": build(t, "arm64", baseLayers(t), gzipped),
	})))
	img, err := image.Open(ctx, archive, "linux/arm64")
	if err != nil {
		t.Fatal(err)
	}
	defer img.Close()
	if img.Config.Architecture != "arm64" || !slices.Equal(img.Other, []string{"linux/amd64"}) {
		t.Errorf("%s, other %v", img.Config.Architecture, img.Other)
	}
	if _, err := image.Open(ctx, archive, "linux/s390x"); err == nil || !strings.Contains(err.Error(), "linux/amd64") {
		t.Errorf("missing platform: %v", err)
	}
}

func TestTamperedContentIsRejected(t *testing.T) {
	good := build(t, "amd64", baseLayers(t), gzipped)
	other := gzipped(tarOf(t, map[string]string{"etc/os-release": "ID=alpine\n"}))
	for d, body := range good.blobs {
		if bytes.Equal(body, good.manifest) {
			continue
		}
		b := built{blobs: maps.Clone(good.blobs), manifest: good.manifest}
		b.blobs[d] = other
		archive := save(t, "bad.tar", tarOf(t, ociFiles(t, map[string]built{"amd64": b})))
		if img, err := image.Open(context.Background(), archive, ""); err == nil {
			img.Close()
			t.Errorf("accepted other content for %s", d)
		}
	}
}

func TestRootfs(t *testing.T) {
	root := fstest.MapFS{
		"etc/os-release":                    {Data: []byte("ID=alpine\nVERSION_ID=3.22.1\n")},
		"lib/apk/db/installed":              {Data: []byte("P:musl\nV:1.2.5-r10\nA:x86_64\no:musl\n")},
		"usr/local/go/VERSION":              {Data: []byte("go1.26.1\n")},
		"etc/shadow":                        {Data: []byte("root::0:0:::::\ndaemon:!:0:0:::::\n")},
		"usr/bin/su":                        {Data: []byte("x"), Mode: fs.ModeSetuid | 0o755},
		"var/lib/open":                      {Data: []byte("x"), Mode: 0o666},
		"srv/a/node_modules/x/package.json": {Data: []byte(`{"name":"x","version":"1.0.0"}`)},
	}
	report, inv, err := image.Rootfs(context.Background(), root, "amd64", options())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range inv.Components {
		names = append(names, c.Name+"@"+c.Version)
	}
	slices.Sort(names)
	if want := []string{"go@1.26.1", "musl@1.2.5-r10", "x@1.0.0"}; !slices.Equal(names, want) {
		t.Errorf("components %q, want %q", names, want)
	}
	for _, id := range []string{"container:empty-password", "container:setuid-files", "container:world-writable", "rootfs:scan-incomplete"} {
		if !slices.ContainsFunc(report.Findings, func(f finding.Finding) bool { return f.ID == id }) {
			t.Errorf("no %s", id)
		}
	}
}

// rewrite sends requests for any registry to the test server.
type rewrite struct{ to *httptest.Server }

func (r rewrite) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return nil, fs.ErrPermission
	}
	out := req.Clone(req.Context())
	out.URL.Host = r.to.Listener.Addr().String()
	return r.to.Client().Transport.RoundTrip(out)
}

func TestPull(t *testing.T) {
	b := build(t, "amd64", baseLayers(t), gzipped)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			w.Write([]byte(`{"token":"anonymous"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer anonymous" {
			w.Header().Set("Www-Authenticate", `Bearer realm="https://auth.example.test/token",service="registry"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		body, ok := b.blobs[id]
		if id == "latest" {
			body, ok = b.manifest, true
		}
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Write(body)
	}))
	defer server.Close()
	registry := image.Registry{Client: &http.Client{Transport: rewrite{server}}}
	img, err := registry.Pull(context.Background(), "registry.example.test/team/demo", "")
	if err != nil {
		t.Fatal(err)
	}
	defer img.Close()
	if components, _ := summary(t, img); !slices.Equal(components, wantComponents) || img.Digest != digest(b.manifest) {
		t.Errorf("%q %s", components, img.Digest)
	}
	// A pinned digest must be what arrives.
	pinned := "registry.example.test/team/demo@" + digest([]byte("something else"))
	if _, err := registry.Pull(context.Background(), pinned, ""); err == nil {
		t.Error("pulled an image that does not match its digest")
	}
}

func TestParseReference(t *testing.T) {
	for in, want := range map[string]image.Reference{
		"nginx":                      {Registry: "registry-1.docker.io", Repository: "library/nginx", Tag: "latest"},
		"docker.io/owner/app:1.2":    {Registry: "registry-1.docker.io", Repository: "owner/app", Tag: "1.2"},
		"localhost:5000/app:v1":      {Registry: "localhost:5000", Repository: "app", Tag: "v1"},
		"ghcr.io/owner/group/app":    {Registry: "ghcr.io", Repository: "owner/group/app", Tag: "latest"},
		"ghcr.io/a/b@" + digest(nil): {Registry: "ghcr.io", Repository: "a/b", Digest: digest(nil)},
	} {
		if got, err := image.ParseReference(in); err != nil || got != want {
			t.Errorf("%s = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "UPPER", "a/../b", "app:bad tag", "app@sha256:abc", "host.test/app?x=1"} {
		if got, err := image.ParseReference(in); err == nil {
			t.Errorf("%q was accepted as %+v", in, got)
		}
	}
}

func FuzzArchive(f *testing.F) {
	f.Add(tarOf(f, ociFiles(f, map[string]built{"amd64": build(f, "amd64", baseLayers(f), gzipped)})))
	f.Add(tarOf(f, map[string]string{"manifest.json": `[{"Config":"c.json","Layers":["l"]}]`, "c.json": "{}", "l": ""}))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if img, err := image.Open(context.Background(), save(t, "f.tar", raw), ""); err == nil {
			img.Close()
		}
	})
}
