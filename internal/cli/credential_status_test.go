package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lafke/lafke/internal/finding"
)

func TestCredentialEvidence(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	root := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		if err := cmd.Run(); err != nil {
			t.Fatal(args, err)
		}
	}
	const name = "a[1].env"
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, path), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string) {
		t.Helper()
		fs := []finding.Finding{{ID: "sast:secrets/hardcoded-credential", Title: "Credential committed to the repository (CWE-798)", Location: &finding.Location{File: name, Line: 1}, Severity: finding.SeverityMedium}, {ID: "sast:secrets-unchecked", Title: "unchecked"}}
		describeCredentials(t.Context(), root, fs)
		if !strings.Contains(fs[0].Title, want) || strings.Contains(fs[0].Title, "committed") || fs[0].Severity != finding.SeverityMedium || fs[1].Title != "unchecked" {
			t.Fatalf("expected %s, got %+v", want, fs)
		}
	}
	write(name, "one")
	check("unknown")
	git("init", "-q", "--template="+t.TempDir())
	check("untracked")
	write(".gitignore", "*.env\n")
	check("ignored")
	git("--literal-pathspecs", "add", "-f", "--", name)
	check("staged")
	git("-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "-qm", "record file")
	check("a tracked file")
	write(name, "two")
	check("a tracked file")
	git("--literal-pathspecs", "add", "--", name)
	write(name, "three")
	check("staged")
}
