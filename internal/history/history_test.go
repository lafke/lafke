package history_test

import (
	"context"
	"github.com/lafke/lafke/internal/engine/enginetest"
	"github.com/lafke/lafke/internal/history"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeletedCredentialAndBudgets(t *testing.T) {
	enginetest.Require(t)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(t.TempDir(), "no-global-config"))
	dir := t.TempDir()
	git := func(args ...string) {
		c := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if raw, e := c.CombinedOutput(); e != nil {
			t.Fatalf("%v %s", e, raw)
		}
	}
	git("init", "-q", "--template="+t.TempDir())
	git("config", "user.name", "Test")
	git("config", "user.email", "test@example.test")
	token := "AKIA" + "1234567890ABCDEF"
	p := filepath.Join(dir, "notes.txt")
	os.WriteFile(p, []byte("access="+token+"\n"), 0600)
	git("add", "notes.txt")
	git("commit", "-qm", "add credential fixture")
	os.Remove(p)
	git("add", "-u")
	git("commit", "-qm", "remove credential fixture")
	r, e := history.Scan(context.Background(), history.Options{Path: dir, Revision: "HEAD", MaxCommits: 10, MaxBlobs: 10})
	if e != nil || len(r.Findings) != 1 || r.Findings[0].ID != "history:secrets/aws-access-key" || strings.Contains(r.Findings[0].Detail, token) {
		t.Fatal(r, e)
	}
	t.Run("missing engine", func(t *testing.T) {
		t.Setenv("LAFKE_ENGINE", filepath.Join(t.TempDir(), "missing"))
		r, err := history.Scan(t.Context(), history.Options{Path: dir, Revision: "HEAD", MaxCommits: 10, MaxBlobs: 10})
		if err == nil || len(r.Findings) != 1 || r.Findings[0].ID != "history:analysis-incomplete" {
			t.Fatal("engine failure must mark the scan incomplete")
		}
	})
	if _, e := os.Stat(p); !os.IsNotExist(e) {
		t.Fatal("working tree restored historical secret")
	}
	if _, e := history.Scan(context.Background(), history.Options{Path: dir, Revision: "HEAD", MaxCommits: 1, MaxBlobs: 10}); e == nil {
		t.Fatal("truncated history passed as complete")
	}
	git("config", "remote.origin.promisor", "true")
	if _, e := history.Scan(context.Background(), history.Options{Path: dir, Revision: "HEAD", MaxCommits: 10, MaxBlobs: 10}); e == nil {
		t.Fatal("partial clone accepted without complete content")
	}
	git("config", "--unset", "remote.origin.promisor")
	head, e := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, ".git", "shallow"), head, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := history.Scan(context.Background(), history.Options{Path: dir, Revision: "HEAD", MaxCommits: 10, MaxBlobs: 10}); e == nil {
		t.Fatal("shallow history passed as complete")
	}
	if err := os.Remove(filepath.Join(dir, ".git", "shallow")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(strings.Repeat("a", 2001)), 0600); err != nil {
		t.Fatal(err)
	}
	git("add", "notes.txt")
	git("commit", "-qm", "add long line fixture")
	partial, err := history.Scan(t.Context(), history.Options{Path: dir, Revision: "HEAD", MaxCommits: 10, MaxBlobs: 10})
	if err == nil {
		t.Fatal("unchecked line passed as complete")
	}
	var reason bool
	for _, f := range partial.Findings {
		if f.ID == "history:secrets-unchecked" {
			reason = strings.Contains(f.Detail, "2000") && !strings.Contains(f.Detail, "Credential pattern")
		}
	}
	if !reason {
		t.Fatal("missing unchecked line reason")
	}

}
