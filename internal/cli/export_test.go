package cli

import "github.com/lafke/lafke/internal/host/system"

// SetHostEnv points host scans at a fixture and returns a restore function.
func SetHostEnv(env system.Env) func() {
	old := hostEnv
	hostEnv = func() system.Env { return env }
	return func() { hostEnv = old }
}
