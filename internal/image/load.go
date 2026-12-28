// Package image reads container images from archives, OCI layouts and registries,
// and reports what is inside them. Images are untrusted: digests are verified, sizes
// are bounded, and nothing in them is run or written to a path they choose.
package image

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/lafke/lafke/internal/imagefs"
)

const (
	maxDocument = 16 << 20 // a manifest, index or configuration
	maxArchive  = 16 << 30 // a decompressed outer archive
	maxEntries  = 100_000  // entries of the outer archive
	maxNesting  = 4        // indexes pointing at indexes
)

// Config is the part of an image configuration lafke evaluates.
type Config struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant"`
	Config       struct {
		User         string              `json:"User"`
		Env          []string            `json:"Env"`
		ExposedPorts map[string]struct{} `json:"ExposedPorts"`
		Entrypoint   []string            `json:"Entrypoint"`
		Cmd          []string            `json:"Cmd"`
		Labels       map[string]string   `json:"Labels"`
	} `json:"config"`
	RootFS struct {
		DiffIDs []string `json:"diff_ids"`
	} `json:"rootfs"`
	History []struct {
		CreatedBy  string `json:"created_by"`
		EmptyLayer bool   `json:"empty_layer"`
	} `json:"history"`
}

// Image is a loaded image. Close releases its temporary files.
type Image struct {
	Reference string
	// Digest is that of the manifest, or of the configuration for a Docker archive.
	Digest string
	// Top is the digest a registry reference resolved to: the index of a
	// multi-platform image, which is what publishers sign.
	Top    string
	Config Config
	Tree   *imagefs.Tree
	// Other lists the platforms of a multi-platform image that were not analyzed.
	Other []string
}

// Close releases the unpacked layers.
func (i *Image) Close() error { return i.Tree.Close() }

// Platform is an operating system and architecture, such as linux/arm64/v8.
type Platform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant,omitempty"`
}

func (p Platform) String() string {
	return strings.TrimSuffix(p.OS+"/"+p.Architecture+"/"+p.Variant, "/")
}

// matches reports whether p satisfies a wanted os/arch or os/arch/variant.
func (p Platform) matches(want string) bool {
	return p.String() == want || p.OS+"/"+p.Architecture == want
}

type descriptor struct {
	MediaType string    `json:"mediaType"`
	Digest    string    `json:"digest"`
	Size      int64     `json:"size"`
	Platform  *Platform `json:"platform"`
}

type manifest struct {
	MediaType string       `json:"mediaType"`
	Config    descriptor   `json:"config"`
	Layers    []descriptor `json:"layers"`
	Manifests []descriptor `json:"manifests"`
}

// blobs is where an image's documents and layers come from.
type blobs interface {
	// manifest returns the manifest or index a descriptor names.
	manifest(ctx context.Context, d descriptor) (io.ReadCloser, error)
	blob(ctx context.Context, d descriptor) (io.ReadCloser, error)
}

var errDigest = errors.New("content does not match its digest")

// verified checks a stream against a digest once it has been read to the end.
type verified struct {
	r    io.Reader
	h    hash.Hash
	want string
}

func verify(r io.Reader, digest string) (*verified, error) {
	algorithm, want, ok := strings.Cut(digest, ":")
	v := &verified{r: r, want: want}
	switch {
	case ok && algorithm == "sha256" && len(want) == 64:
		v.h = sha256.New()
	case ok && algorithm == "sha512" && len(want) == 128:
		v.h = sha512.New()
	default:
		return nil, fmt.Errorf("unsupported digest %q", digest)
	}
	return v, nil
}

func (v *verified) Read(p []byte) (int, error) {
	n, err := v.r.Read(p)
	v.h.Write(p[:n])
	return n, err
}

// check reads what is left and compares.
func (v *verified) check() error {
	if _, err := io.Copy(io.Discard, v); err != nil {
		return err
	}
	if hex.EncodeToString(v.h.Sum(nil)) != v.want {
		return errDigest
	}
	return nil
}

func document(ctx context.Context, open func(context.Context, descriptor) (io.ReadCloser, error), d descriptor) ([]byte, error) {
	rc, err := open(ctx, d)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	raw, err := io.ReadAll(io.LimitReader(rc, maxDocument+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxDocument {
		return nil, errors.New("a manifest or configuration is too large")
	}
	v, err := verify(bytes.NewReader(raw), d.Digest)
	if err != nil {
		return nil, err
	}
	return raw, v.check()
}

// assemble resolves a descriptor to the manifest of the wanted platform and applies
// its layers.
func assemble(ctx context.Context, src blobs, choices []descriptor, platform string) (*Image, error) {
	img := &Image{}
	var m manifest
	for depth := 0; ; depth++ {
		if depth > maxNesting {
			return nil, errors.New("image indexes are nested too deeply")
		}
		d, other, err := choose(choices, platform)
		if err != nil {
			return nil, err
		}
		img.Other = append(img.Other, other...)
		raw, err := document(ctx, src.manifest, d)
		if err != nil {
			return nil, fmt.Errorf("manifest %s: %w", d.Digest, err)
		}
		m = manifest{}
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("manifest %s: %w", d.Digest, err)
		}
		if m.Manifests == nil {
			img.Digest = d.Digest
			break
		}
		choices = m.Manifests
	}
	raw, err := document(ctx, src.blob, m.Config)
	if err != nil {
		return nil, fmt.Errorf("image configuration: %w", err)
	}
	if err := json.Unmarshal(raw, &img.Config); err != nil {
		return nil, fmt.Errorf("image configuration: %w", err)
	}
	if n := len(img.Config.RootFS.DiffIDs); n != len(m.Layers) {
		return nil, fmt.Errorf("the configuration lists %d layers and the manifest %d", n, len(m.Layers))
	}
	got := Platform{img.Config.OS, img.Config.Architecture, img.Config.Variant}
	if platform != "" && !got.matches(platform) {
		return nil, fmt.Errorf("the image is for %s, not %s", got, platform)
	}
	img.Tree, err = imagefs.NewTree(imagefs.DefaultLimits())
	if err != nil {
		return nil, err
	}
	for i, l := range m.Layers {
		if err := apply(ctx, img.Tree, src, l, img.Config.RootFS.DiffIDs[i]); err != nil {
			img.Tree.Close()
			return nil, fmt.Errorf("layer %d (%s): %w", i, l.Digest, err)
		}
	}
	return img, nil
}

// choose picks the manifest for the platform. Entries that describe no runnable
// platform, such as build attestations, are not images.
func choose(choices []descriptor, platform string) (descriptor, []string, error) {
	var images []descriptor
	for _, d := range choices {
		if d.Platform == nil || d.Platform.OS != "unknown" {
			images = append(images, d)
		}
	}
	if len(images) == 0 {
		return descriptor{}, nil, errors.New("no image manifest")
	}
	if len(images) == 1 {
		return images[0], nil, nil
	}
	var names []string
	chosen := -1
	for i, d := range images {
		if d.Platform == nil {
			return descriptor{}, nil, errors.New("the archive holds several images; give it one")
		}
		want := platform
		if want == "" {
			want = defaultPlatform()
		}
		if chosen < 0 && d.Platform.matches(want) {
			chosen = i
			continue
		}
		names = append(names, d.Platform.String())
	}
	if chosen < 0 {
		return descriptor{}, nil, fmt.Errorf("no image for the platform; choose with --platform from: %s", strings.Join(names, ", "))
	}
	return images[chosen], names, nil
}

// apply decompresses a layer and adds it, verifying both the stored and the
// uncompressed digest.
func apply(ctx context.Context, tree *imagefs.Tree, src blobs, d descriptor, diffID string) error {
	rc, err := src.blob(ctx, d)
	if err != nil {
		return err
	}
	defer rc.Close()
	var stored *verified
	var compressed io.Reader = rc
	if d.Digest != "" {
		if stored, err = verify(rc, d.Digest); err != nil {
			return err
		}
		compressed = stored
	}
	plain, done, err := decompress(compressed)
	if err != nil {
		return err
	}
	defer done()
	content, err := verify(plain, diffID)
	if err != nil {
		return err
	}
	if err := tree.Apply(&contextReader{ctx, content}); err != nil {
		return err
	}
	if err := content.check(); err != nil {
		return err
	}
	if stored != nil {
		return stored.check()
	}
	return nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *contextReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// decompress recognizes gzip, zstd and plain tar by their first bytes.
func decompress(r io.Reader) (io.Reader, func(), error) {
	br := bufio.NewReader(r)
	head, _ := br.Peek(4)
	switch {
	case len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b:
		z, err := gzip.NewReader(br)
		if err != nil {
			return nil, nil, err
		}
		return z, func() { z.Close() }, nil
	case len(head) == 4 && string(head) == "\x28\xb5\x2f\xfd":
		// The window bound keeps a small layer from asking for gigabytes of memory.
		z, err := zstd.NewReader(br, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(128<<20))
		if err != nil {
			return nil, nil, err
		}
		return z, z.Close, nil
	}
	return br, func() {}, nil
}

// archive is the entries of a tar file, read in place.
type archive struct {
	f     *os.File
	files map[string]section
	links map[string]string
}

type section struct{ off, size int64 }

func indexArchive(f *os.File) (*archive, error) {
	a := &archive{f: f, files: map[string]section{}, links: map[string]string{}}
	tr := tar.NewReader(f)
	for n := 0; ; n++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return a, nil
		}
		if errors.Is(err, tar.ErrInsecurePath) && h != nil {
			err = nil
		}
		if err != nil {
			return nil, fmt.Errorf("image archive: %w", err)
		}
		if n >= maxEntries {
			return nil, errors.New("image archive: too many entries")
		}
		name := path.Clean(h.Name)
		switch h.Typeflag {
		case tar.TypeReg:
			// The tar reader does not read ahead, so the file is positioned at the data.
			off, err := f.Seek(0, io.SeekCurrent)
			if err != nil {
				return nil, err
			}
			a.files[name] = section{off, h.Size}
		case tar.TypeSymlink:
			a.links[name] = path.Join(path.Dir(name), h.Linkname)
		case tar.TypeLink:
			a.links[name] = path.Clean(h.Linkname)
		}
	}
}

func (a *archive) Open(name string) (io.ReadCloser, error) {
	for range 8 {
		if s, ok := a.files[name]; ok {
			return io.NopCloser(io.NewSectionReader(a.f, s.off, s.size)), nil
		}
		to, ok := a.links[name]
		if !ok {
			break
		}
		name = to
	}
	return nil, fmt.Errorf("%s is not in the image: %w", name, fs.ErrNotExist)
}

// layout reads the files of an OCI image layout, from a directory or an archive.
type layout struct {
	open func(string) (io.ReadCloser, error)
}

func (l layout) blob(_ context.Context, d descriptor) (io.ReadCloser, error) {
	algorithm, sum, ok := strings.Cut(d.Digest, ":")
	if !ok || !hexString(sum) || algorithm != "sha256" && algorithm != "sha512" {
		return nil, fmt.Errorf("unsupported digest %q", d.Digest)
	}
	return l.open("blobs/" + algorithm + "/" + sum)
}

func (l layout) manifest(ctx context.Context, d descriptor) (io.ReadCloser, error) {
	return l.blob(ctx, d)
}

func hexString(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil && s != ""
}

// docker reads the archive "docker save" wrote before it wrote OCI layouts, whose
// files are named by manifest.json and verified by the configuration's digests.
type docker struct {
	a      *archive
	config []byte
	layers []string
}

func (s docker) manifest(context.Context, descriptor) (io.ReadCloser, error) {
	m := manifest{Config: descriptor{Digest: sumOf(s.config)}}
	for _, l := range s.layers {
		m.Layers = append(m.Layers, descriptor{MediaType: l})
	}
	raw, err := json.Marshal(m)
	return io.NopCloser(bytes.NewReader(raw)), err
}

func (s docker) blob(_ context.Context, d descriptor) (io.ReadCloser, error) {
	if d.MediaType != "" {
		return s.a.Open(path.Clean(d.MediaType))
	}
	return io.NopCloser(bytes.NewReader(s.config)), nil
}

func sumOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func fromDockerManifest(ctx context.Context, a *archive, raw []byte, platform string) (*Image, error) {
	var entries []struct {
		Config   string
		RepoTags []string
		Layers   []string
	}
	if err := json.Unmarshal(raw, &entries); err != nil || len(entries) == 0 {
		return nil, errors.New("manifest.json: not a Docker image archive")
	}
	if len(entries) > 1 {
		return nil, errors.New("the archive holds several images; save one at a time")
	}
	rc, err := a.Open(path.Clean(entries[0].Config))
	if err != nil {
		return nil, err
	}
	config, err := io.ReadAll(io.LimitReader(rc, maxDocument))
	rc.Close()
	if err != nil {
		return nil, err
	}
	// The file is named after its digest, which must then hold.
	name := strings.TrimSuffix(path.Base(entries[0].Config), ".json")
	if len(name) == 64 && hexString(name) && "sha256:"+name != sumOf(config) {
		return nil, fmt.Errorf("image configuration: %w", errDigest)
	}
	src := docker{a, config, entries[0].Layers}
	raw, err = json.Marshal(manifest{Config: descriptor{Digest: sumOf(config)}})
	if err != nil {
		return nil, err
	}
	m, err := src.manifest(ctx, descriptor{})
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(m)
	if err != nil {
		return nil, err
	}
	img, err := assemble(ctx, src, []descriptor{{Digest: sumOf(body)}}, platform)
	if err != nil {
		return nil, err
	}
	img.Digest = sumOf(config)
	if len(entries[0].RepoTags) > 0 {
		img.Reference = entries[0].RepoTags[0]
	}
	return img, nil
}

func fromIndex(ctx context.Context, open func(string) (io.ReadCloser, error), raw []byte, platform string) (*Image, error) {
	var index manifest
	if err := json.Unmarshal(raw, &index); err != nil {
		return nil, fmt.Errorf("index.json: %w", err)
	}
	return assemble(ctx, layout{open}, index.Manifests, platform)
}

func readDocument(open func(string) (io.ReadCloser, error), name string) ([]byte, error) {
	rc, err := open(name)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, maxDocument))
}

// Open loads an image from a tar archive (OCI or Docker, plain or compressed) or
// from an OCI image layout directory. platform, such as linux/arm64, chooses from a
// multi-platform image; empty means this machine's architecture.
func Open(ctx context.Context, name, platform string) (*Image, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		root, err := os.OpenRoot(name)
		if err != nil {
			return nil, err
		}
		defer root.Close()
		open := func(n string) (io.ReadCloser, error) { return root.Open(n) }
		raw, err := readDocument(open, "index.json")
		if err != nil {
			return nil, fmt.Errorf("not an OCI image layout: %w", err)
		}
		return fromIndex(ctx, open, raw, platform)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file or directory")
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	plain, cleanup, err := uncompressed(ctx, f)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	a, err := indexArchive(plain)
	if err != nil {
		return nil, err
	}
	// Current Docker writes both; the OCI index carries verifiable digests.
	if raw, err := readDocument(a.Open, "index.json"); err == nil {
		img, err := fromIndex(ctx, a.Open, raw, platform)
		if err != nil {
			return nil, err
		}
		img.Reference = reference(raw)
		return img, nil
	}
	raw, err := readDocument(a.Open, "manifest.json")
	if err != nil {
		return nil, errors.New("neither index.json nor manifest.json: not an image archive")
	}
	return fromDockerManifest(ctx, a, raw, platform)
}

func reference(index []byte) string {
	var doc struct {
		Manifests []struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"manifests"`
	}
	if json.Unmarshal(index, &doc) != nil || len(doc.Manifests) == 0 {
		return ""
	}
	a := doc.Manifests[0].Annotations
	if name := a["io.containerd.image.name"]; name != "" {
		return name
	}
	return a["org.opencontainers.image.ref.name"]
}

// uncompressed returns f, or a temporary decompressed copy of a compressed archive.
func uncompressed(ctx context.Context, f *os.File) (*os.File, func(), error) {
	head := make([]byte, 4)
	n, _ := f.ReadAt(head, 0)
	gz := n >= 2 && head[0] == 0x1f && head[1] == 0x8b
	if !gz && string(head[:n]) != "\x28\xb5\x2f\xfd" {
		return f, func() {}, nil
	}
	r, done, err := decompress(f)
	if err != nil {
		return nil, nil, err
	}
	defer done()
	tmp, err := os.CreateTemp("", "lafke-archive-*")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { tmp.Close(); os.Remove(tmp.Name()) }
	size, err := io.Copy(tmp, io.LimitReader(&contextReader{ctx, r}, maxArchive+1))
	if err == nil && size > maxArchive {
		err = errors.New("the archive is larger than the size limit")
	}
	if err == nil {
		_, err = tmp.Seek(0, io.SeekStart)
	}
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	return tmp, cleanup, nil
}
