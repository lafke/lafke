package image

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	maxBlob       = 10 << 30
	maxImageBytes = 20 << 30
)

var (
	repositoryName = regexp.MustCompile(`^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*$`)
	tagName        = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	digestName     = regexp.MustCompile(`^sha(256:[a-f0-9]{64}|512:[a-f0-9]{128})$`)
	challengeParam = regexp.MustCompile(`(\w+)="([^"]*)"`)
)

// Reference names an image in a registry.
type Reference struct {
	Registry, Repository, Tag, Digest string
}

// ParseReference reads names such as nginx:latest or ghcr.io/owner/app@sha256:...
// Docker Hub is assumed when no registry is named.
func ParseReference(s string) (Reference, error) {
	var r Reference
	name, digest, pinned := strings.Cut(s, "@")
	if pinned {
		if !digestName.MatchString(digest) {
			return r, fmt.Errorf("image reference %q: malformed digest", s)
		}
		r.Digest = digest
	}
	first, rest, ok := strings.Cut(name, "/")
	if ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		r.Registry, name = first, rest
	}
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name, r.Tag = name[:i], name[i+1:]
		if !tagName.MatchString(r.Tag) {
			return r, fmt.Errorf("image reference %q: malformed tag", s)
		}
	}
	if r.Registry == "" || r.Registry == "docker.io" || r.Registry == "index.docker.io" {
		r.Registry = "registry-1.docker.io"
		if !strings.Contains(name, "/") {
			name = "library/" + name
		}
	}
	if !repositoryName.MatchString(name) || strings.ContainsAny(r.Registry, "/?#@ ") {
		return r, fmt.Errorf("image reference %q: malformed name", s)
	}
	r.Repository = name
	if r.Tag == "" && r.Digest == "" {
		r.Tag = "latest"
	}
	return r, nil
}

// Registry pulls images over the OCI distribution API, without credentials.
type Registry struct {
	// Client performs the requests; its transport may be replaced in tests.
	Client *http.Client
}

// NewRegistry returns a client that only ever speaks HTTPS.
func NewRegistry() Registry {
	return Registry{Client: &http.Client{
		Timeout: 30 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || len(via) >= 5 {
				return errors.New("refusing the registry's redirect")
			}
			return nil
		},
	}}
}

type pull struct {
	c     Registry
	ref   Reference
	token string
	// top is the manifest the tag or digest named.
	top   []byte
	bytes int64
}

const accept = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, " +
	"application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json"

func (p *pull) get(ctx context.Context, kind, id string) (*http.Response, error) {
	u := url.URL{Scheme: "https", Host: p.ref.Registry, Path: "/v2/" + p.ref.Repository + "/" + kind + "/" + id}
	for attempt := range 2 {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", accept)
		req.Header.Set("User-Agent", "lafke")
		if p.token != "" {
			// The client drops this header when a redirect leaves the registry.
			req.Header.Set("Authorization", "Bearer "+p.token)
		}
		res, err := p.c.Client.Do(req)
		if err != nil {
			return nil, err
		}
		if res.StatusCode == http.StatusOK {
			return res, nil
		}
		res.Body.Close()
		if res.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("%s: %w", p.ref.Registry, errNotFound)
		}
		if res.StatusCode == http.StatusUnauthorized && attempt == 0 {
			if err := p.authorize(ctx, res.Header.Get("Www-Authenticate")); err != nil {
				return nil, err
			}
			continue
		}
		return nil, fmt.Errorf("%s answered %s (only public images can be pulled)", p.ref.Registry, res.Status)
	}
	return nil, fmt.Errorf("%s refused the request", p.ref.Registry)
}

// authorize takes the anonymous token a registry offers for reading.
func (p *pull) authorize(ctx context.Context, challenge string) error {
	scheme, params, _ := strings.Cut(challenge, " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return fmt.Errorf("%s needs credentials, which are not supported", p.ref.Registry)
	}
	values := map[string]string{}
	for _, m := range challengeParam.FindAllStringSubmatch(params, -1) {
		values[m[1]] = m[2]
	}
	u, err := url.Parse(values["realm"])
	if err != nil || u.Scheme != "https" || u.User != nil {
		return fmt.Errorf("%s names an unusable token endpoint", p.ref.Registry)
	}
	q := u.Query()
	q.Set("service", values["service"])
	q.Set("scope", "repository:"+p.ref.Repository+":pull")
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	res, err := p.c.Client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var body struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&body) != nil {
		return fmt.Errorf("%s gave no anonymous token; the image may be private", p.ref.Registry)
	}
	if p.token = body.Token; p.token == "" {
		p.token = body.AccessToken
	}
	return nil
}

func (p *pull) manifest(ctx context.Context, d descriptor) (io.ReadCloser, error) {
	if sumOf(p.top) == d.Digest {
		return io.NopCloser(bytes.NewReader(p.top)), nil
	}
	if !digestName.MatchString(d.Digest) {
		return nil, fmt.Errorf("unsupported digest %q", d.Digest)
	}
	res, err := p.get(ctx, "manifests", d.Digest)
	if err != nil {
		return nil, err
	}
	return res.Body, nil
}

func (p *pull) blob(ctx context.Context, d descriptor) (io.ReadCloser, error) {
	if !digestName.MatchString(d.Digest) {
		return nil, fmt.Errorf("unsupported digest %q", d.Digest)
	}
	if d.Size < 0 || d.Size > maxBlob || p.bytes+d.Size > maxImageBytes {
		return nil, errors.New("the image is larger than the download limit")
	}
	p.bytes += d.Size
	res, err := p.get(ctx, "blobs", d.Digest)
	if err != nil {
		return nil, err
	}
	// Nothing past the declared size is read; a shorter body fails its digest.
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(res.Body, d.Size), res.Body}, nil
}

// Pull loads an image from a registry. Only the request for the named image leaves
// the machine.
func (c Registry) Pull(ctx context.Context, name, platform string) (*Image, error) {
	ref, err := ParseReference(name)
	if err != nil {
		return nil, err
	}
	p := &pull{c: c, ref: ref}
	id := ref.Digest
	if id == "" {
		id = ref.Tag
	}
	res, err := p.get(ctx, "manifests", id)
	if err != nil {
		return nil, err
	}
	p.top, err = io.ReadAll(io.LimitReader(res.Body, maxDocument))
	res.Body.Close()
	if err != nil {
		return nil, err
	}
	digest := sumOf(p.top)
	if ref.Digest != "" {
		digest = ref.Digest
	}
	img, err := assemble(ctx, p, []descriptor{{Digest: digest}}, platform)
	if err != nil {
		return nil, err
	}
	img.Reference, img.Top = name, digest
	return img, nil
}

var errNotFound = errors.New("the registry has no such document (404 Not Found)")
