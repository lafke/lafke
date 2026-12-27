// Package collector reads what is installed on a host. Each operating system has its
// own file and none depends on another; all of them only read.
package collector

import (
	"context"
	"fmt"

	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/system"
)

// Collect reads the operating system and its installed software. A part that cannot be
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
	Tools(ctx, env, &inv)
	inv.Normalize()
	return inv
}

func plural(n int, noun string) string {
	if n != 1 {
		noun += "s"
	}
	return fmt.Sprintf("%d %s", n, noun)
}
