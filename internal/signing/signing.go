// Package signing verifies against exactly one independently provisioned pin.
package signing

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"errors"
)

const label = "COMPSIG-MLDSA87-ECDSA-P521-SHA512"
const pointSize = 133

var params = mldsa.MLDSA87()

// RFC 10073 sections 2 and 3, with an empty application context.
func message(raw []byte) []byte {
	h := sha512.Sum512(raw)
	return append([]byte("CompositeAlgorithmSignatures2025"+label+"\x00"), h[:]...)
}

type Key struct {
	legacy ed25519.PrivateKey
	ml     *mldsa.PrivateKey
	ec     *ecdsa.PrivateKey
	public []byte
}

// Generate returns a local secret (ML-DSA seed followed by the raw P-521
// scalar) and the RFC 10073 public key. Keep each pair dedicated to one use.
func Generate() ([]byte, []byte, error) {
	ml, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, nil, err
	}
	ec, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	scalar, err := ec.Bytes()
	if err != nil {
		return nil, nil, err
	}
	secret := append(ml.Bytes(), scalar...)
	k, err := Parse(secret)
	if err != nil {
		return nil, nil, err
	}
	return secret, k.Public(), nil
}

func Parse(secret []byte) (*Key, error) {
	switch len(secret) {
	case ed25519.SeedSize:
		k := ed25519.NewKeyFromSeed(secret)
		return &Key{legacy: k, public: k.Public().(ed25519.PublicKey)}, nil
	case mldsa.PrivateKeySize + 66:
		ml, err := mldsa.NewPrivateKey(params, secret[:mldsa.PrivateKeySize])
		if err != nil {
			return nil, err
		}
		ec, err := ecdsa.ParseRawPrivateKey(elliptic.P521(), secret[mldsa.PrivateKeySize:])
		if err != nil {
			return nil, err
		}
		point, err := ec.PublicKey.Bytes()
		if err != nil {
			return nil, err
		}
		return &Key{ml: ml, ec: ec, public: append(ml.PublicKey().Bytes(), point...)}, nil
	default:
		return nil, errors.New("invalid signing key size")
	}
}
func (k *Key) Public() []byte { return k.public }
func (k *Key) Sign(raw []byte) ([]byte, error) {
	if k.legacy != nil {
		return ed25519.Sign(k.legacy, raw), nil
	}
	input := message(raw)
	first, err := k.ml.Sign(rand.Reader, input, &mldsa.Options{Context: label})
	if err != nil {
		return nil, err
	}
	digest := sha512.Sum512(input)
	second, err := ecdsa.SignASN1(rand.Reader, k.ec, digest[:])
	if err != nil {
		return nil, err
	}
	return append(first, second...), nil
}

func ValidSize(pin []byte) bool {
	return len(pin) == ed25519.PublicKeySize || len(pin) == params.PublicKeySize()+pointSize
}

func Verify(pin, raw, sig []byte) bool {
	if len(pin) == ed25519.PublicKeySize {
		return ed25519.Verify(pin, raw, sig)
	}
	n := params.SignatureSize()
	if !ValidSize(pin) || len(sig) <= n || len(sig) > n+139 {
		return false
	}
	ec, err := ecdsa.ParseUncompressedPublicKey(elliptic.P521(), pin[params.PublicKeySize():])
	if err != nil {
		return false
	}
	input := message(raw)
	digest := sha512.Sum512(input)
	if !ecdsa.VerifyASN1(ec, digest[:], sig[n:]) {
		return false
	}
	ml, err := mldsa.NewPublicKey(params, pin[:params.PublicKeySize()])
	return err == nil && mldsa.Verify(ml, input, sig[:n], &mldsa.Options{Context: label}) == nil
}
