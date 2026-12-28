package signature_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"github.com/lafke/lafke/internal/signature"
)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestPublicKey(t *testing.T) {
	key, other := newKey(t), newKey(t)
	artifact := []byte("document")
	sum := sha256.Sum256(artifact)
	raw, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sidecar := []byte(base64.StdEncoding.EncodeToString(raw) + "\n")
	var v signature.Verifier
	got, err := v.Blob(artifact, sidecar, signature.Signer{Key: &key.PublicKey})
	if err != nil || got.Method != signature.MethodKey || len(got.Signer) != 71 {
		t.Fatalf("%+v %v", got, err)
	}
	for name, tc := range map[string]struct {
		artifact, sidecar []byte
		key               *ecdsa.PrivateKey
	}{
		"tampered document": {[]byte("documenT"), sidecar, key},
		"another key":       {artifact, sidecar, other},
		"not a signature":   {artifact, []byte("yes"), key},
		"empty":             {artifact, nil, key},
		"not a bundle":      {artifact, []byte(`{"signed":true}`), key},
	} {
		if _, err := v.Blob(tc.artifact, tc.sidecar, signature.Signer{Key: &tc.key.PublicKey}); !errors.Is(err, signature.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, bad := range []signature.Signer{{}, {Identity: "a"}, {Key: &key.PublicKey, Identity: "a", Issuer: "b"}} {
		if _, err := v.Blob(artifact, sidecar, bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

// The virtual Sigstore of sigstore-go signs as Fulcio and Rekor would.
func TestKeyless(t *testing.T) {
	sigstore, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	const identity, issuer = "https://example.test/workflow", "https://issuer.example.test"
	artifact := []byte("document")
	entity, err := sigstore.Sign(identity, issuer, artifact)
	if err != nil {
		t.Fatal(err)
	}
	v := signature.Verifier{Root: func() (root.TrustedMaterial, error) { return sigstore, nil },
		Requirements: []verify.VerifierOption{verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1)}}
	check := func(body []byte, signer signature.Signer) error {
		_, err := v.Entity(entity, verify.WithArtifact(bytes.NewReader(body)), signer)
		return err
	}
	if err := check(artifact, signature.Signer{Identity: identity, Issuer: issuer}); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"tampered":       check([]byte("other"), signature.Signer{Identity: identity, Issuer: issuer}),
		"other identity": check(artifact, signature.Signer{Identity: identity + "x", Issuer: issuer}),
		"other issuer":   check(artifact, signature.Signer{Identity: identity, Issuer: issuer + "x"}),
	} {
		if !errors.Is(err, signature.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A root that did not issue the certificate rejects it.
	stranger, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	v.Root = func() (root.TrustedMaterial, error) { return stranger, nil }
	if err := check(artifact, signature.Signer{Identity: identity, Issuer: issuer}); !errors.Is(err, signature.ErrInvalid) {
		t.Errorf("foreign root: %v", err)
	}
	if _, err := signature.Trusted("", true)(); err == nil {
		t.Error("offline without a root must not go to the network")
	}
}

// Without a certificate timestamp a certificate is not accepted by default.
func TestKeylessRequiresACertificateTimestamp(t *testing.T) {
	sigstore, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	entity, err := sigstore.Sign("a@example.test", "https://issuer.example.test", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	v := signature.Verifier{Root: func() (root.TrustedMaterial, error) { return sigstore, nil }}
	_, err = v.Entity(entity, verify.WithArtifact(bytes.NewReader([]byte("x"))), signature.Signer{Identity: "a@example.test", Issuer: "https://issuer.example.test"})
	if !errors.Is(err, signature.ErrInvalid) {
		t.Fatal(err)
	}
}
