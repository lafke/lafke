package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeHost fails the test on any HTTP request, so each command here proves that it
// sends none. Commands that cannot work without the network must say so.
func TestOfflineSendsNoRequest(t *testing.T) {
	fakeHost(t)
	t.Setenv("LAFKE_ENGINE", "")
	dir := t.TempDir()
	trust := filepath.Join(dir, "trust.yaml")
	document := filepath.Join(dir, "vex.json")
	for path, body := range map[string]string{
		trust:    "schema: 1\nissuers:\n  - author: vendor\n    identity: vex@example.test\n    oidcIssuer: https://issuer.example.test\n    products: [\"pkg:pypi/demo\"]\n",
		document: `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex","author":"vendor","timestamp":"2026-01-01T00:00:00Z","version":1,"statements":[]}`,
		// A keyless signature that does not verify must not send anything to find out.
		document + ".sigstore.json": "{}",
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	target := wheel(t, "demo", "1.0")
	for _, args := range [][]string{
		{"host", "--offline"},
		{"host", "db", "status", "--offline"},
		{"artifact", target, "--offline"},
		{"rootfs", dir, "--offline"},
	} {
		if out, code := status(t, args...); code == 0 && args[1] != "db" {
			t.Errorf("%v reported a complete clean result without data:\n%s", args, out)
		}
	}
	for _, args := range [][]string{
		{"host", "db", "update", "--offline"},
		{"container", "nginx", "--scanner", "native", "--offline"},
		{"container", "nginx", "--offline"},
		{"artifact", target, "--offline", "--vex", document, "--vex-trust", trust},
	} {
		out, err := runCLIErr(t, args...)
		if err == nil {
			t.Errorf("%v: succeeded offline:\n%s", args, out)
		} else if strings.Contains(err.Error(), "unexpected request") {
			t.Errorf("%v: %v", args, err)
		}
	}
}
