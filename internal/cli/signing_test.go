package cli

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/lafke/lafke/internal/signing"
)

func TestHybridServiceSecret(t *testing.T) {
	secret, _, err := signing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key")
	if err = os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(secret)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = readServiceKey("", path, true); err != nil {
		t.Fatal(err)
	}
	if _, err = serviceSecret("", path); err == nil {
		t.Fatal("signing key accepted for AES")
	}
}
