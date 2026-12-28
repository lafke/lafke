package image_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lafke/lafke/internal/image"
	"github.com/lafke/lafke/internal/signature"
)

func sign(t *testing.T, key *ecdsa.PrivateKey, message []byte) string {
	t.Helper()
	sum := sha256.Sum256(message)
	raw, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// legacy is the .sig manifest cosign writes for a payload naming signed.
func legacy(t *testing.T, key *ecdsa.PrivateKey, signed string, blobs map[string][]byte) {
	t.Helper()
	payload := fmt.Appendf(nil, `{"critical":{"identity":{},"image":{"docker-manifest-digest":%q},"type":"cosign container image signature"},"optional":null}`, signed)
	blobs[digest(payload)] = payload
	blobs["legacy"] = fmt.Appendf(nil, `{"layers":[{"mediaType":"application/vnd.dev.cosign.simplesigning.v1+json","digest":%q,"size":%d,"annotations":{"dev.cosignproject.cosign/signature":%q}}]}`,
		digest(payload), len(payload), sign(t, key, payload))
}

// referrer is a key-signed Sigstore bundle over an in-toto statement about signed.
func referrer(t *testing.T, key *ecdsa.PrivateKey, signed, predicate string, blobs map[string][]byte) {
	t.Helper()
	statement(t, key, signed, "https://in-toto.io/Statement/v1", predicate, blobs)
}

func statement(t *testing.T, key *ecdsa.PrivateKey, signed, layer, predicate string, blobs map[string][]byte) {
	t.Helper()
	const payloadType = "application/vnd.in-toto+json"
	statement := fmt.Appendf(nil, `{"_type":%q,"subject":[{"digest":{"sha256":%q}}],"predicateType":%q,"predicate":{}}`,
		layer, strings.TrimPrefix(signed, "sha256:"), predicate)
	pae := fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(statement), statement)
	bundle, err := json.Marshal(map[string]any{
		"mediaType":            "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{"publicKey": map[string]any{"hint": "test"}},
		"dsseEnvelope": map[string]any{"payloadType": payloadType, "payload": statement,
			"signatures": []any{map[string]any{"sig": sign(t, key, pae)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	manifest := fmt.Appendf(nil, `{"artifactType":"application/vnd.dev.sigstore.bundle.v0.3+json","layers":[{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","digest":%q,"size":%d}]}`,
		digest(bundle), len(bundle))
	blobs[digest(bundle)], blobs[digest(manifest)] = bundle, manifest
	blobs["referrers"] = fmt.Appendf(nil, `{"manifests":[{"digest":%q,"artifactType":"application/vnd.dev.sigstore.bundle.v0.3+json"}]}`, digest(manifest))
}

func TestSignatures(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := build(t, "amd64", baseLayers(t), gzipped)
	signed := digest(b.manifest)
	const slsa = "https://slsa.dev/provenance/v1"
	attested := map[string][3]int{
		"attestation only":                      {1, 0, 0},
		"attestation other key":                 {0, 1, 0},
		"attestation other image":               {0, 0, 1},
		"attestation of another statement type": {0, 1, 0},
	}
	for name, tc := range map[string]struct {
		store    func(map[string][]byte)
		found    int
		verified bool
	}{
		"unsigned":      {func(map[string][]byte) {}, 0, false},
		"tag":           {func(m map[string][]byte) { legacy(t, key, signed, m) }, 1, true},
		"tag other key": {func(m map[string][]byte) { legacy(t, other, signed, m) }, 1, false},
		// A valid signature copied from another image must not count.
		"tag other image": {func(m map[string][]byte) { legacy(t, key, digest([]byte("other")), m) }, 1, false},
		"bundle":          {func(m map[string][]byte) { referrer(t, key, signed, signature.CosignPredicate, m) }, 1, true},
		"bundle other key": {func(m map[string][]byte) {
			referrer(t, other, signed, signature.CosignPredicate, m)
		}, 1, false},
		"bundle other image": {func(m map[string][]byte) {
			referrer(t, key, digest([]byte("other")), signature.CosignPredicate, m)
		}, 1, false},
		// An attestation about the image is not a signature of it.
		"attestation only":      {func(m map[string][]byte) { referrer(t, key, signed, slsa, m) }, 0, false},
		"attestation other key": {func(m map[string][]byte) { referrer(t, other, signed, slsa, m) }, 0, false},
		// An attestation copied from another image proves nothing about this one.
		"attestation other image": {func(m map[string][]byte) {
			referrer(t, key, digest([]byte("other")), slsa, m)
		}, 0, false},
		"attestation of another statement type": {func(m map[string][]byte) {
			statement(t, key, signed, "https://example.test/Statement/v9", slsa, m)
		}, 0, false},
		"attestation without a predicate type": {func(m map[string][]byte) { referrer(t, key, signed, "", m) }, 1, false},
	} {
		stored := map[string][]byte{}
		tc.store(stored)
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			var body []byte
			switch {
			case strings.Contains(r.URL.Path, "/referrers/"):
				body = stored["referrers"]
			case strings.HasSuffix(id, ".sig"):
				body = stored["legacy"]
			case id == "latest":
				body = b.manifest
			default:
				if body = stored[id]; body == nil {
					body = b.blobs[id]
				}
			}
			if body == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Write(body)
		}))
		registry := image.Registry{Client: &http.Client{Transport: rewrite{server}}}
		img, err := registry.Pull(context.Background(), "registry.example.test/team/demo", "")
		if err != nil {
			t.Fatal(name, err)
		}
		got, err := registry.Signatures(context.Background(), img, signature.Signer{Key: &key.PublicKey}, signature.Verifier{})
		if err != nil || got.Verified != tc.verified || got.Found != tc.found || got.Digest != signed || got.Verified == (got.Reason != "") {
			t.Errorf("%s: %+v %v", name, got, err)
		}
		want := attested[name]
		if lists := [3]int{len(got.Attestations), len(got.Rejected), len(got.Elsewhere)}; lists != want {
			t.Errorf("%s: verified, rejected, elsewhere = %v, want %v", name, lists, want)
		}
		img.Close()
		server.Close()
	}
}
