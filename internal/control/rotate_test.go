package control_test

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/lafke/lafke/internal/control"
	"github.com/lafke/lafke/internal/identity"
	"github.com/lafke/lafke/internal/signing"
)

func TestAuditRotation(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{1}, 32)
	old := bytes.Repeat([]byte{2}, 32)
	next, _, err := signing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	s, err := control.Open(dir, key, []identity.Binding{{Subject: "admin", Tenant: "a", Roles: []string{"admin"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SetSigner(old); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "backup")
	if err = s.RotateAudit(dir, next); err == nil {
		t.Fatal("overwrote archive")
	}
	if err = s.RotateAudit(archive, next); err != nil {
		t.Fatal(err)
	}
	if err = s.RotateAudit(archive+"2", old); err == nil {
		t.Fatal("allowed downgrade")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = control.Open(dir, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.SetSigner(old) == nil {
		t.Fatal("accepted old key")
	}
	if err = s.SetSigner(next); err != nil {
		t.Fatal(err)
	}
	if err = control.Restore(archive, filepath.Join(t.TempDir(), "restored"), key, old); err != nil {
		t.Fatal(err)
	}
}
