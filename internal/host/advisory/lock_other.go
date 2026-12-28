//go:build !unix && !windows

package advisory

import "os"

// lockFile does nothing where the system offers no file lock.
func lockFile(*os.File) error { return nil }
