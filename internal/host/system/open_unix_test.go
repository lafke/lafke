//go:build unix

package system

import (
	"path/filepath"
	"syscall"
	"testing"
)

func TestOpeningAPipeDoesNotBlock(t *testing.T) {
	root := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(root, "os-release"), 0o600); err != nil {
		t.Skip(err)
	}
	if _, err := (Env{Root: root}).ReadFile("os-release"); err == nil {
		t.Fatal("a pipe was read")
	}
}
