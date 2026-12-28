package image

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/lafke/lafke/internal/signature"
)

const (
	bundleType     = "application/vnd.dev.sigstore.bundle"
	simpleSigning  = "application/vnd.dev.cosign.simplesigning.v1+json"
	maxSignature   = 1 << 20
	maxSignatures  = 32
	annotationSig  = "dev.cosignproject.cosign/signature"
	annotationCert = "dev.sigstore.cosign/certificate"
	annotationLog  = "dev.sigstore.cosign/bundle"
)

// Verification is what was established about an image's signatures. Finding a
// signature and verifying one are different things.
type Verification struct {
	// Digest is what was verified: the digest the reference resolved to.
	Digest string
	// Found counts the signatures stored with the image, verified or not.
	Found    int
	Verified bool
	Method   string
	Signer   string
	// Attestations are the predicate types of the statements the same signer made.
	Attestations []string
	// Rejected are the predicate types of stored statements about this digest that
	// did not verify, and Elsewhere of those that name another subject. Neither is
	// established by any signature.
	Rejected  []string
	Elsewhere []string
	// Reason says why nothing was verified.
	Reason string
}

type signatureManifest struct {
	ArtifactType string `json:"artifactType"`
	Layers       []struct {
		MediaType   string            `json:"mediaType"`
		Digest      string            `json:"digest"`
		Size        int64             `json:"size"`
		Annotations map[string]string `json:"annotations"`
	} `json:"layers"`
}

// Signatures looks in the registry for the signatures of an image and verifies them
// against signer. Sigstore bundles attached as referrers and the legacy cosign .sig
// tag are read.
func (c Registry) Signatures(ctx context.Context, img *Image, signer signature.Signer, v signature.Verifier) (Verification, error) {
	out := Verification{Digest: img.Top}
	ref, err := ParseReference(img.Reference)
	if err != nil {
		return out, err
	}
	if !digestName.MatchString(out.Digest) {
		return out, errors.New("the image has no registry digest to verify")
	}
	p := &pull{c: c, ref: ref}
	tag := strings.Replace(out.Digest, ":", "-", 1)
	var reasons []string
	rejected := func(err error) {
		if reason := err.Error(); !slices.Contains(reasons, reason) && len(reasons) < 3 {
			reasons = append(reasons, reason)
		}
	}

	var index struct {
		Manifests []struct {
			Digest       string `json:"digest"`
			ArtifactType string `json:"artifactType"`
		} `json:"manifests"`
	}
	raw, err := p.document(ctx, "referrers", out.Digest)
	if errors.Is(err, errNotFound) {
		// A registry without the referrers API keeps the same index under a tag.
		raw, err = p.document(ctx, "manifests", tag)
	}
	switch {
	case errors.Is(err, errNotFound):
	case err != nil:
		return out, err
	default:
		if err := json.Unmarshal(raw, &index); err != nil {
			return out, fmt.Errorf("referrers: %w", err)
		}
	}
	looked := 0
	for _, d := range index.Manifests {
		if !strings.HasPrefix(d.ArtifactType, bundleType) || !digestName.MatchString(d.Digest) || looked >= maxSignatures {
			continue
		}
		looked++
		m, err := p.signatureManifest(ctx, d.Digest)
		if err != nil {
			return out, err
		}
		for _, l := range m.Layers {
			if !strings.HasPrefix(l.MediaType, bundleType) {
				continue
			}
			body, err := p.small(ctx, descriptor{Digest: l.Digest, Size: l.Size})
			if err != nil {
				return out, err
			}
			result, claim, err := v.Statement(body, out.Digest, signer)
			predicate := claim.Predicate
			isSignature := predicate == signature.CosignPredicate
			if isSignature || predicate == "" {
				out.Found++
			}
			switch {
			case err != nil:
				rejected(err)
				list := &out.Rejected
				if !claim.Subject {
					list = &out.Elsewhere
				}
				if !isSignature && predicate != "" && !slices.Contains(*list, predicate) {
					*list = append(*list, predicate)
				}
			case isSignature:
				out.Verified, out.Method, out.Signer = true, result.Method, result.Signer
			case !slices.Contains(out.Attestations, predicate):
				out.Attestations = append(out.Attestations, predicate)
			}
		}
	}

	m, err := p.signatureManifest(ctx, tag+".sig")
	switch {
	case errors.Is(err, errNotFound):
	case err != nil:
		return out, err
	}
	for i, l := range m.Layers {
		if l.MediaType != simpleSigning || i >= maxSignatures {
			continue
		}
		out.Found++
		body, err := p.small(ctx, descriptor{Digest: l.Digest, Size: l.Size})
		if err != nil {
			return out, err
		}
		result, err := v.Image(signature.Legacy{Payload: body, Signature: l.Annotations[annotationSig],
			Certificate: l.Annotations[annotationCert], Rekor: l.Annotations[annotationLog]}, out.Digest, signer)
		if err != nil {
			rejected(err)
			continue
		}
		out.Verified, out.Method, out.Signer = true, result.Method, result.Signer
	}
	slices.Sort(out.Attestations)
	slices.Sort(out.Rejected)
	slices.Sort(out.Elsewhere)
	switch {
	case out.Verified:
	case out.Found == 0:
		out.Reason = "no signature is stored with the image"
	default:
		out.Reason = strings.Join(reasons, "; ")
	}
	return out, nil
}

// document reads a bounded registry document.
func (p *pull) document(ctx context.Context, kind, id string) ([]byte, error) {
	res, err := p.get(ctx, kind, id)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxSignature+1))
	if err == nil && len(raw) > maxSignature {
		err = errors.New("a signature document is too large")
	}
	return raw, err
}

func (p *pull) signatureManifest(ctx context.Context, id string) (signatureManifest, error) {
	var m signatureManifest
	raw, err := p.document(ctx, "manifests", id)
	if err != nil {
		return m, err
	}
	if digestName.MatchString(id) && sumOf(raw) != id {
		return m, fmt.Errorf("signature manifest %s: %w", id, errDigest)
	}
	return m, json.Unmarshal(raw, &m)
}

// small reads a signature blob and checks its digest.
func (p *pull) small(ctx context.Context, d descriptor) ([]byte, error) {
	if d.Size > maxSignature {
		return nil, errors.New("a signature is too large")
	}
	return document(ctx, p.blob, d)
}
