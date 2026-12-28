package signature

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"
	"time"

	in_toto "github.com/in-toto/attestation/go/v1"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	sig "github.com/sigstore/sigstore/pkg/signature"
)

// CosignPredicate is the statement type of a cosign image signature. Every other
// type is an attestation about the image, not a signature of it.
const CosignPredicate = "https://sigstore.dev/cosign/sign/v1"

// statementTypes are the in-toto statement layers read. cosign still writes v0.1.
var statementTypes = []string{"https://in-toto.io/Statement/v1", "https://in-toto.io/Statement/v0.1"}

// Claim is what a stored statement says about itself. Only a nil error from
// Statement makes it more than a claim.
type Claim struct {
	Predicate string
	// Subject says the statement names the digest asked about.
	Subject bool
}

// Statement verifies a Sigstore bundle holding a signed in-toto statement about the
// artifact with this digest, such as "sha256:...". The claim is returned as far as
// it could be read, verified or not.
func (v Verifier) Statement(raw []byte, digest string, signer Signer) (Result, Claim, error) {
	var claim Claim
	if err := signer.valid(); err != nil {
		return Result{}, claim, err
	}
	algorithm, sum, _ := strings.Cut(digest, ":")
	want, err := hex.DecodeString(sum)
	if err != nil || len(want) == 0 {
		return Result{}, claim, fmt.Errorf("%w: unusable digest %q", ErrInvalid, digest)
	}
	b := new(bundle.Bundle)
	if err := b.UnmarshalJSON(raw); err != nil {
		return Result{}, claim, fmt.Errorf("%w: not a Sigstore bundle: %v", ErrInvalid, err)
	}
	envelope, err := b.Envelope()
	if err != nil {
		return Result{}, claim, fmt.Errorf("%w: the bundle holds no signed statement", ErrInvalid)
	}
	statement, err := envelope.Statement()
	if err != nil {
		return Result{}, claim, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	claim.Predicate = statement.GetPredicateType()
	claim.Subject = slices.ContainsFunc(statement.GetSubject(), func(r *in_toto.ResourceDescriptor) bool {
		return strings.EqualFold(r.GetDigest()[algorithm], sum)
	})
	if !slices.Contains(statementTypes, statement.GetType()) || claim.Predicate == "" {
		return Result{}, claim, fmt.Errorf("%w: not an in-toto statement with a predicate type", ErrInvalid)
	}
	artifact := verify.WithArtifactDigest(algorithm, want)
	if signer.Key == nil {
		result, err := v.Entity(b, artifact, signer)
		return result, claim, err
	}
	key, err := sig.LoadVerifier(signer.Key, crypto.SHA256)
	if err != nil {
		return Result{}, claim, err
	}
	material := root.NewTrustedPublicKeyMaterial(func(string) (root.TimeConstrainedVerifier, error) {
		return root.NewExpiringKey(key, time.Time{}, time.Now().Add(time.Hour)), nil
	})
	// The key is what is trusted, so no log entry or timestamp is required.
	verifier, err := verify.NewVerifier(material, verify.WithNoObserverTimestamps())
	if err != nil {
		return Result{}, claim, err
	}
	if _, err := verifier.Verify(b, verify.NewPolicy(artifact, verify.WithKey())); err != nil {
		return Result{}, claim, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	name, err := Fingerprint(signer.Key)
	return Result{Method: MethodKey, Signer: name}, claim, err
}

// Legacy is the signature cosign stores beside an image in the .sig tag: the signed
// payload and, as annotations, the signature and what proves a keyless one.
type Legacy struct {
	Payload                       []byte
	Signature, Certificate, Rekor string
}

// Image verifies a legacy cosign signature of the image with this digest.
func (v Verifier) Image(l Legacy, digest string, signer Signer) (Result, error) {
	if err := signer.valid(); err != nil {
		return Result{}, err
	}
	var payload struct {
		Critical struct {
			Image struct {
				Digest string `json:"docker-manifest-digest"`
			} `json:"image"`
			Type string `json:"type"`
		} `json:"critical"`
	}
	if err := json.Unmarshal(l.Payload, &payload); err != nil || payload.Critical.Type != "cosign container image signature" {
		return Result{}, fmt.Errorf("%w: not a cosign image signature payload", ErrInvalid)
	}
	// A valid signature of another image proves nothing about this one.
	if payload.Critical.Image.Digest != digest {
		return Result{}, fmt.Errorf("%w: it signs another image", ErrInvalid)
	}
	if signer.Key != nil {
		return v.withKey(l.Payload, []byte(l.Signature), nil, signer.Key)
	}
	b, err := l.bundle()
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	sum := sha256.Sum256(l.Payload)
	return v.Entity(b, verify.WithArtifactDigest("sha256", sum[:]), signer)
}

// bundle turns the annotations of a keyless legacy signature into a Sigstore bundle.
func (l Legacy) bundle() (*bundle.Bundle, error) {
	signed, err := base64.StdEncoding.DecodeString(l.Signature)
	if err != nil {
		return nil, fmt.Errorf("the signature is not base64")
	}
	block, _ := pem.Decode([]byte(l.Certificate))
	if block == nil {
		return nil, fmt.Errorf("a keyless signature needs a certificate")
	}
	var rekor struct {
		SignedEntryTimestamp []byte
		Payload              struct {
			Body           []byte `json:"body"`
			IntegratedTime int64  `json:"integratedTime"`
			LogIndex       int64  `json:"logIndex"`
			LogID          string `json:"logID"`
		}
	}
	if err := json.Unmarshal([]byte(l.Rekor), &rekor); err != nil {
		return nil, fmt.Errorf("a keyless signature needs its transparency log entry")
	}
	id, err := hex.DecodeString(rekor.Payload.LogID)
	if err != nil {
		return nil, fmt.Errorf("unreadable transparency log entry")
	}
	var entry struct {
		Kind    string `json:"kind"`
		Version string `json:"apiVersion"`
	}
	if err := json.Unmarshal(rekor.Payload.Body, &entry); err != nil {
		return nil, fmt.Errorf("unreadable transparency log entry")
	}
	sum := sha256.Sum256(l.Payload)
	return bundle.NewBundle(&protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle+json;version=0.1",
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_X509CertificateChain{X509CertificateChain: &protocommon.X509CertificateChain{
				Certificates: []*protocommon.X509Certificate{{RawBytes: block.Bytes}}}},
			TlogEntries: []*protorekor.TransparencyLogEntry{{
				LogIndex: rekor.Payload.LogIndex, LogId: &protocommon.LogId{KeyId: id},
				KindVersion:       &protorekor.KindVersion{Kind: entry.Kind, Version: entry.Version},
				IntegratedTime:    rekor.Payload.IntegratedTime,
				InclusionPromise:  &protorekor.InclusionPromise{SignedEntryTimestamp: rekor.SignedEntryTimestamp},
				CanonicalizedBody: rekor.Payload.Body,
			}},
		},
		Content: &protobundle.Bundle_MessageSignature{MessageSignature: &protocommon.MessageSignature{
			MessageDigest: &protocommon.HashOutput{Algorithm: protocommon.HashAlgorithm_SHA2_256, Digest: sum[:]},
			Signature:     signed,
		}},
	})
}
