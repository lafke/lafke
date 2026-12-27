// Package collector reads what is installed on a host. Each operating system has its
// own file and none depends on another; all of them only read.
package collector

import (
	"context"
	"fmt"

	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/system"
)

// Platform reads only which operating system this is, enough to choose its data.
func Platform(env system.Env) inventory.OS {
	inv := inventory.Inventory{OS: inventory.OS{Family: env.GOOS, ID: env.GOOS, Arch: env.GOARCH}}
	switch env.GOOS {
	case "linux":
		readOSRelease(env, &inv)
	case "darwin":
		inv.OS.ID = "macos"
	}
	return inv.OS
}

// Collect reads the operating system and its installed packages; Tools adds developer
// tools. A part that cannot be
// read is recorded as a check, so it is never mistaken for an empty one.
func Collect(ctx context.Context, env system.Env) inventory.Inventory {
	inv := inventory.Inventory{OS: inventory.OS{Family: env.GOOS, ID: env.GOOS, Arch: env.GOARCH}}
	switch env.GOOS {
	case "linux":
		collectLinux(ctx, env, &inv)
	case "darwin":
		collectDarwin(ctx, env, &inv)
	case "windows":
		collectWindows(ctx, env, &inv)
	default:
		inv.Record("os", inventory.StatusUnchecked, "operating system inventory is not supported on "+env.GOOS)
	}
	inv.Normalize()
	return inv
}

func plural(n int, noun string) string {
	if n != 1 {
		noun += "s"
	}
	return fmt.Sprintf("%d %s", n, noun)
}
