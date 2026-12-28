//go:build unix

package imagefs_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/lafke/lafke/internal/imagefs"
)

func TestNamedPipeIsNotOpened(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "os-release"), 0o600); err != nil {
		t.Skip("no named pipes:", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := imagefs.New(root.FS().(fs.ReadLinkFS)).Open("os-release"); err == nil {
		t.Error("opened a named pipe")
	}
}
