package vex

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/lafke/lafke/internal/signature"
)

// VerificationUnsigned marks a document trusted by a local setting, with no signature.
const VerificationUnsigned = "unsigned-local"

// Issuer binds a VEX author to who must have signed that author's documents.
type Issuer struct {
	Author     string `yaml:"author"`
	PublicKey  string `yaml:"publicKey"`
	Identity   string `yaml:"identity"`
	OIDCIssuer string `yaml:"oidcIssuer"`
	// Products limits the issuer to package URLs with one of these prefixes.
	Products []string `yaml:"products"`
	// MaxAgeDays stops older statements from being applied.
	MaxAgeDays int `yaml:"maxAgeDays"`

	signer signature.Signer
}

// Trust is who the user trusts to speak about what. It is given on the command line
// and never read from the scanned project, which could otherwise excuse itself.
type Trust struct {
	Schema      int      `yaml:"schema"`
	TrustedRoot string   `yaml:"trustedRoot"`
	Issuers     []Issuer `yaml:"issuers"`
	// Unsigned names authors whose unsigned documents are accepted.
	Unsigned []string `yaml:"-"`
}

// LoadTrust reads a trust file. Paths in it are relative to it.
func LoadTrust(path string) (Trust, error) {
	var t Trust
	raw, err := os.ReadFile(path)
	if err != nil {
		return t, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&t); err != nil {
		return t, fmt.Errorf("%s: %w", path, err)
	}
	if t.Schema != 1 || len(t.Issuers) == 0 {
		return t, fmt.Errorf("%s: a trust file has schema: 1 and at least one issuer", path)
	}
	beside := func(p string) string {
		if p == "" || filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(filepath.Dir(path), p)
	}
	t.TrustedRoot = beside(t.TrustedRoot)
	for i := range t.Issuers {
		issuer := &t.Issuers[i]
		if issuer.Author == "" {
			return t, fmt.Errorf("%s: issuer %d has no author", path, i+1)
		}
		issuer.signer = signature.Signer{Identity: issuer.Identity, Issuer: issuer.OIDCIssuer}
		if issuer.PublicKey != "" {
			if issuer.signer.Key, err = signature.LoadKey(beside(issuer.PublicKey)); err != nil {
				return t, fmt.Errorf("%s: %s: %w", path, issuer.Author, err)
			}
		}
		keyless := issuer.Identity != "" && issuer.OIDCIssuer != ""
		if (issuer.signer.Key != nil) == (issuer.Identity != "" || issuer.OIDCIssuer != "") || issuer.signer.Key == nil && !keyless {
			return t, fmt.Errorf("%s: %s: give publicKey, or identity and oidcIssuer", path, issuer.Author)
		}
	}
	return t, nil
}

// sidecars are where a document's signature is looked for, beside it.
var sidecars = []string{".sigstore.json", ".sig"}

func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxDocument+1))
	if err == nil && len(raw) > maxDocument {
		err = errors.New("too large")
	}
	return raw, err
}

// Open reads a VEX file and establishes whether it may be believed. A signature that
// does not verify for the author's signer is an error: the file was altered, or is
// not the issuer's.
func Open(path string, t Trust, verifier signature.Verifier, now time.Time) (Received, error) {
	raw, err := readLimited(path)
	if err != nil {
		return Received{}, err
	}
	d, err := Read(filepath.Base(path), bytes.NewReader(raw))
	if err != nil {
		return d, err
	}
	sum := sha256.Sum256(raw)
	d.Digest = "sha256:" + hex.EncodeToString(sum[:])

	var sidecar []byte
	for _, suffix := range sidecars {
		sidecar, err = readLimited(path + suffix)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return d, fmt.Errorf("signature of %s: %w", d.Name, err)
		}
	}
	var issuers []Issuer
	for _, i := range t.Issuers {
		if i.Author == d.Author {
			issuers = append(issuers, i)
		}
	}
	unsigned := false
	for _, a := range t.Unsigned {
		unsigned = unsigned || a == d.Author
	}
	switch {
	case sidecar != nil && len(issuers) > 0:
		// An author may have several signers, such as a key being rotated.
		var failure error
		for _, issuer := range issuers {
			result, err := verifier.Blob(raw, sidecar, issuer.signer)
			if err != nil {
				failure = err
				continue
			}
			d.Verification, d.Signer, d.Products = result.Method, result.Signer, issuer.Products
			if issuer.MaxAgeDays > 0 {
				d.NotBefore = now.AddDate(0, 0, -issuer.MaxAgeDays)
			}
			return d, nil
		}
		return d, fmt.Errorf("%s claims to be from %q: %w", d.Name, d.Author, failure)
	case unsigned:
		d.Verification = VerificationUnsigned
	case sidecar != nil:
		d.Reason = "no signer is trusted for this author"
	default:
		d.Reason = "the document is not signed"
		if len(issuers) == 0 {
			d.Reason = "the author is not trusted"
		}
	}
	return d, nil
}
