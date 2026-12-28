package vex_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore/pkg/cryptoutils"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/signature"
	"github.com/lafke/lafke/internal/vex"
)

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func sign(t *testing.T, key *ecdsa.PrivateKey, body string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(body))
	raw, err := key.Sign(rand.Reader, sum[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestOnlyVerifiedDocumentsSuppress(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := cryptoutils.MarshalPublicKeyToPEM(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "vendor.pub"), string(pub))
	trustFile := filepath.Join(dir, "trust.yaml")
	load := func(extra string) vex.Trust {
		write(t, trustFile, "schema: 1\nissuers:\n  - author: Vendor\n    publicKey: vendor.pub\n"+extra)
		tr, err := vex.LoadTrust(trustFile)
		if err != nil {
			t.Fatal(err)
		}
		return tr
	}
	doc := filepath.Join(dir, "v.json")
	report := finding.New("host", []finding.Finding{{ID: "known-vulnerability:CVE-2026-0001", Severity: finding.SeverityHigh,
		Advisory: &finding.Advisory{IDs: []string{"CVE-2026-0001"}}}})
	packages := func(finding.Finding) []string { return []string{"pkg:deb/debian/openssl@3.5.1-1?arch=amd64"} }
	apply := func(trust vex.Trust, now time.Time) (finding.Finding, error) {
		d, err := vex.Open(doc, trust, signature.Verifier{}, now)
		if err != nil {
			return finding.Finding{}, err
		}
		return vex.Apply(report, packages, []vex.Received{d}).Findings[0], nil
	}
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

	write(t, doc, openVEXInput)
	f, err := apply(load(""), now)
	if err != nil || f.Suppressed != nil || !strings.Contains(f.VEX.Note, "not signed") {
		t.Fatalf("unsigned: %+v %v", f.VEX, err)
	}
	write(t, doc+".sig", sign(t, key, openVEXInput))
	f, err = apply(load(""), now)
	if err != nil || f.Suppressed == nil || f.VEX.Verification != signature.MethodKey || f.VEX.Signer == "" || f.VEX.DocumentDigest == "" || f.VEX.Timestamp == "" {
		t.Fatalf("signed: %+v %v", f.VEX, err)
	}
	if f, err = apply(load("    products: [\"pkg:deb/ubuntu/\"]\n"), now); err != nil || f.Suppressed != nil {
		t.Fatalf("outside the issuer's products: %+v %v", f.VEX, err)
	}
	if f, err = apply(load("    maxAgeDays: 30\n"), now); err != nil || f.Suppressed != nil || !strings.Contains(f.VEX.Note, "older") {
		t.Fatalf("stale: %+v %v", f.VEX, err)
	}
	// The same file signed for one author cannot speak for another.
	write(t, doc, strings.Replace(openVEXInput, `"Vendor"`, `"Other"`, 1))
	if f, err = apply(load(""), now); err != nil || f.Suppressed != nil {
		t.Fatalf("another author: %+v %v", f.VEX, err)
	}
	// Altering the signed bytes rejects the document.
	write(t, doc, openVEXInput+" ")
	if _, err = apply(load(""), now); !errors.Is(err, signature.ErrInvalid) {
		t.Fatalf("tampered: %v", err)
	}
	// A local setting cannot excuse a bad signature from a trusted issuer.
	trust := load("")
	trust.Unsigned = []string{"Vendor"}
	if _, err = apply(trust, now); !errors.Is(err, signature.ErrInvalid) {
		t.Fatalf("tampered with local trust: %v", err)
	}
	for _, bad := range []string{"", "schema: 1\n", "schema: 2\nissuers: [{author: a}]\n", "schema: 1\nissuers: [{author: a}]\n",
		"schema: 1\nissuers: [{author: a, identity: x}]\n", "schema: 1\nissuers: [{author: a, publicKey: vendor.pub, identity: x}]\n",
		"schema: 1\nissuers: [{author: a, publicKey: vendor.pub, typo: 1}]\n"} {
		write(t, trustFile, bad)
		if _, err := vex.LoadTrust(trustFile); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
