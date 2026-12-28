// Package signature verifies detached signatures and Sigstore bundles against a
// signer the caller chose to trust. The cryptography is Sigstore's and the standard
// library's; a signature that merely exists proves nothing.
package signature

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"

	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	sig "github.com/sigstore/sigstore/pkg/signature"
)

// How a signature was verified.
const (
	MethodKey     = "public-key"
	MethodKeyless = "sigstore-keyless"
)

// ErrInvalid reports a signature that does not verify for the signer.
var ErrInvalid = errors.New("the signature does not verify")

// Signer is who a signature must come from: the holder of a public key, or a
// certificate identity from one OIDC issuer.
type Signer struct {
	Key              crypto.PublicKey
	Identity, Issuer string
}

// LoadKey reads a PEM public key, such as cosign.pub.
func LoadKey(path string) (crypto.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return cryptoutils.UnmarshalPEMToPublicKey(raw)
}

func (s Signer) valid() error {
	keyless := s.Identity != "" || s.Issuer != ""
	switch {
	case s.Key != nil && !keyless:
		return nil
	case s.Key == nil && s.Identity != "" && s.Issuer != "":
		return nil
	}
	return errors.New("a signer is either a public key, or an identity with its OIDC issuer")
}

// Result is what was established.
type Result struct {
	Method string
	// Signer is the certificate identity, or the SHA-256 of the public key.
	Signer string
}

// Verifier verifies against one Sigstore trusted root. The zero value needs no root
// and verifies public key signatures only.
type Verifier struct {
	// Root supplies the trusted root for keyless signatures.
	Root func() (root.TrustedMaterial, error)
	// Requirements replaces what a keyless signature must carry. Only tests set it:
	// the virtual Sigstore they sign with issues no certificate timestamps.
	Requirements []verify.VerifierOption
}

// Trusted is the source of the Sigstore trusted root: a file, or else the public good
// instance through TUF, which needs the network.
func Trusted(path string, offline bool) func() (root.TrustedMaterial, error) {
	return sync.OnceValues(func() (root.TrustedMaterial, error) {
		if path != "" {
			return root.NewTrustedRootFromPath(path)
		}
		if offline {
			return nil, errors.New("keyless verification needs a trusted root file in offline mode")
		}
		client, err := tuf.New(tuf.DefaultOptions())
		if err != nil {
			return nil, err
		}
		return root.GetTrustedRoot(client)
	})
}

// Blob verifies that artifact was signed by signer. sidecar is a Sigstore bundle, as
// written by cosign sign-blob --bundle, or for a public key a base64 signature, as
// written by cosign sign-blob --output-signature.
func (v Verifier) Blob(artifact, sidecar []byte, signer Signer) (Result, error) {
	if err := signer.valid(); err != nil {
		return Result{}, err
	}
	var b *bundle.Bundle
	if trimmed := bytes.TrimSpace(sidecar); len(trimmed) > 0 && trimmed[0] == '{' {
		b = new(bundle.Bundle)
		if err := b.UnmarshalJSON(trimmed); err != nil {
			return Result{}, fmt.Errorf("%w: not a Sigstore bundle: %v", ErrInvalid, err)
		}
	}
	if signer.Key != nil {
		return v.withKey(artifact, sidecar, b, signer.Key)
	}
	if b == nil {
		return Result{}, fmt.Errorf("%w: a keyless signature needs a Sigstore bundle", ErrInvalid)
	}
	return v.Entity(b, verify.WithArtifact(bytes.NewReader(artifact)), signer)
}

// Entity verifies a signed Sigstore entity against a certificate identity, requiring
// a certificate timestamp and a transparency log entry.
func (v Verifier) Entity(entity verify.SignedEntity, artifact verify.ArtifactPolicyOption, signer Signer) (Result, error) {
	if v.Root == nil {
		return Result{}, errors.New("keyless verification needs a Sigstore trusted root")
	}
	material, err := v.Root()
	if err != nil {
		return Result{}, fmt.Errorf("Sigstore trusted root: %w", err)
	}
	requirements := v.Requirements
	if requirements == nil {
		requirements = []verify.VerifierOption{
			verify.WithSignedCertificateTimestamps(1), verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1)}
	}
	verifier, err := verify.NewVerifier(material, requirements...)
	if err != nil {
		return Result{}, err
	}
	identity, err := verify.NewShortCertificateIdentity(signer.Issuer, "", signer.Identity, "")
	if err != nil {
		return Result{}, err
	}
	if _, err := verifier.Verify(entity, verify.NewPolicy(artifact, verify.WithCertificateIdentity(identity))); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return Result{Method: MethodKeyless, Signer: signer.Identity}, nil
}

// Fingerprint names a public key.
func Fingerprint(key crypto.PublicKey) (string, error) {
	der, err := cryptoutils.MarshalPublicKeyToDER(key)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func (v Verifier) withKey(artifact, sidecar []byte, b *bundle.Bundle, key crypto.PublicKey) (Result, error) {
	verifier, err := sig.LoadVerifier(key, crypto.SHA256)
	if err != nil {
		return Result{}, err
	}
	var raw []byte
	switch {
	case b == nil:
		if raw, err = base64.StdEncoding.DecodeString(string(bytes.TrimSpace(sidecar))); err != nil {
			return Result{}, fmt.Errorf("%w: not a base64 signature", ErrInvalid)
		}
	default:
		message := b.GetMessageSignature()
		if message == nil {
			return Result{}, fmt.Errorf("%w: the bundle does not sign this file; attestations are verified as such", ErrInvalid)
		}
		if d := message.GetMessageDigest(); d != nil {
			sum := sha256.Sum256(artifact)
			if d.GetAlgorithm() != protocommon.HashAlgorithm_SHA2_256 || !bytes.Equal(d.GetDigest(), sum[:]) {
				return Result{}, fmt.Errorf("%w: the bundle is for another file", ErrInvalid)
			}
		}
		raw = message.GetSignature()
	}
	if err := verifier.VerifySignature(bytes.NewReader(raw), bytes.NewReader(artifact)); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	name, err := Fingerprint(key)
	if err != nil {
		return Result{}, err
	}
	return Result{Method: MethodKey, Signer: name}, nil
}
