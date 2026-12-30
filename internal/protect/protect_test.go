package protect_test

import (
	"context"
	"github.com/lafke/lafke/internal/control"
	"github.com/lafke/lafke/internal/engine/enginetest"
	"github.com/lafke/lafke/internal/protect"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIndexContentAndAuthenticatedException(t *testing.T) {
	enginetest.Require(t)
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		if b, e := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); e != nil {
			t.Fatalf("%v %s", e, b)
		}
	}
	run("init", "-q")
	secret := "ghp_" + strings.Repeat("A", 36)
	path := filepath.Join(dir, "document.md")
	_ = os.WriteFile(path, []byte(secret), 0600)
	run("add", "document.md")
	_ = os.WriteFile(path, []byte("clean worktree; staged credential remains"), 0600)
	r, e := protect.Staged(context.Background(), dir)
	if e != nil || len(r.Findings) == 0 {
		t.Fatal(r, e)
	}
	if strings.Contains(r.Findings[0].Detail, secret) {
		t.Fatal("secret disclosed")
	}
	f := r.Findings[0]
	if !strings.Contains(f.Title, "staged") {
		t.Fatal("missing staged evidence")
	}
	t.Run("missing engine", func(t *testing.T) {
		t.Setenv("LAFKE_ENGINE", filepath.Join(t.TempDir(), "missing"))
		if _, err := protect.Staged(t.Context(), dir); err == nil {
			t.Fatal("unchecked index accepted")
		}
	})
	a := control.Approval{ID: "exception", Artifact: protect.Artifact(f), Rule: f.ID, Status: "approved", Requester: "developer", Reviewer: "security", Reason: "test-only", Expires: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	accepted := protect.Apply(r, map[string]control.Approval{"exception": a}, time.Now())
	if accepted.Findings[0].Suppressed == nil {
		t.Fatal("valid exception rejected")
	}
	r.Findings[0].Suppressed = nil
	a.Reviewer = a.Requester
	if protect.Apply(r, map[string]control.Approval{"exception": a}, time.Now()).Findings[0].Suppressed != nil {
		t.Fatal("self-approved bypass")
	}
	if _, e = protect.Receive(context.Background(), dir, strings.NewReader(strings.Repeat("a", 65537))); e == nil {
		t.Fatal("truncated hook input accepted")
	}
}

func TestStagedRetainsCoverageGapsAndOtherResults(t *testing.T) {
	enginetest.Require(t)
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		if err := exec.Command("git", append([]string{"-C", dir}, args...)...).Run(); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q", "--template="+t.TempDir())
	for name, content := range map[string]string{
		"a.txt":     strings.Repeat("x", 2001),
		"large.txt": strings.Repeat("y", (512<<10)+1),
		"b.txt":     "ghp_" + strings.Repeat("A", 36),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	git("add", "--", "a.txt", "b.txt", "large.txt")
	report, err := protect.Staged(t.Context(), dir)
	if err == nil {
		t.Fatal("partial staged check must fail")
	}
	var gap, match, large bool
	for _, f := range report.Findings {
		if f.Location == nil {
			continue
		}
		switch f.Location.File {
		case "large.txt":
			large = f.ID == "protect:secrets-unchecked" && strings.Contains(f.Title, "512")
		case "a.txt":
			gap = f.ID == "protect:secrets-unchecked" && strings.Contains(f.Detail, "2000")
		case "b.txt":
			match = strings.HasPrefix(f.ID, "protect:secrets/")
		}
	}
	if !gap || !match || !large {
		t.Fatalf("coverage gap retained: %t, other finding retained: %t, size gap: %t", gap, match, large)
	}
}
