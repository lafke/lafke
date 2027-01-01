package signing

import (
	"bytes"
	"encoding/base64"
	"os"
	"testing"
)

func TestRFC10073(t *testing.T) {
	// RFC 10073, id-MLDSA87-ECDSA-P521-SHA512, pk and s only.
	data, err := os.ReadFile("testdata/rfc10073.txt")
	if err != nil {
		t.Fatal(err)
	}
	parts := bytes.Fields(data)
	if len(parts) != 2 {
		t.Fatal("invalid fixture")
	}
	pub, err := base64.StdEncoding.DecodeString(string(parts[0]))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(string(parts[1]))
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(pub, []byte("The quick brown fox jumps over the lazy dog."), sig) {
		t.Fatal("RFC signature rejected")
	}
}

func TestBothRequired(t *testing.T) {
	secret, pin, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	k, err := Parse(secret)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("test")
	sig, err := k.Sign(msg)
	if err != nil || !Verify(pin, msg, sig) {
		t.Fatal("round trip", err)
	}
	for _, i := range []int{0, len(sig) - 1} {
		sig[i] ^= 1
		if Verify(pin, msg, sig) {
			t.Fatal("accepted corrupt signature", i)
		}
		sig[i] ^= 1
	}
	n := params.SignatureSize()
	for _, bad := range [][]byte{nil, sig[:n], sig[n:], append(bytes.Clone(sig), 0)} {
		if Verify(pin, msg, bad) {
			t.Fatal("accepted bad length", len(bad))
		}
	}
	legacy, err := Parse(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	old, err := legacy.Sign(msg)
	if err != nil || Verify(pin, msg, old) || Verify(legacy.Public(), msg, sig) || Verify(pin, nil, sig) {
		t.Fatal("wrong pin or message accepted")
	}
}
func BenchmarkVerify(b *testing.B) {
	for _, size := range []int{32, 98} {
		secret, _, err := Generate()
		if err != nil {
			b.Fatal(err)
		}
		k, err := Parse(secret[:size])
		if err != nil {
			b.Fatal(err)
		}
		msg := []byte("test")
		sig, err := k.Sign(msg)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(map[int]string{32: "legacy", 98: "hybrid"}[size], func(b *testing.B) {
			for b.Loop() {
				if !Verify(k.Public(), msg, sig) {
					b.Fatal("verification failed")
				}
			}
		})
	}
}

func TestRetiredHybridSizes(t *testing.T) {
	if ValidSize(make([]byte, 2689)) {
		t.Fatal("accepted retired public key size")
	}
	if _, err := Parse(make([]byte, 80)); err == nil {
		t.Fatal("accepted retired signing key size")
	}
}
