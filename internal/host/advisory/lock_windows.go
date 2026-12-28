//go:build windows

package advisory

import (
	"os"

	"golang.org/x/sys/windows"
)

// lockFile takes an exclusive lock that the system releases when the file is closed or
// the process ends.
func lockFile(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, new(windows.Overlapped))
}
