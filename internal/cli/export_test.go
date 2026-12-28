package cli

import (
	"net/http"

	"github.com/lafke/lafke/internal/host/advisory"
	"github.com/lafke/lafke/internal/host/system"
)

// SetHostEnv points host scans at a fixture and returns a restore function.
func SetHostEnv(env system.Env) func() {
	old := hostEnv
	hostEnv = func() system.Env { return env }
	return func() { hostEnv = old }
}

// SetHostTransport answers advisory downloads and returns a restore function.
func SetHostTransport(transport http.RoundTripper) func() {
	old := hostFetcher
	hostFetcher = func() *advisory.Fetcher {
		f := old()
		f.HTTP.Transport, f.RetryDelay = transport, 0
		return f
	}
	return func() { hostFetcher = old }
}

// ExitStatus is the exit status Execute gives an error from a command.
func ExitStatus(err error) int {
	var e exitError
	switch {
	case err == nil:
		return exitOK
	case asExit(err, &e):
		return e.code
	}
	return exitFail
}

// HostRoot is the root of the fixture host scans read.
func HostRoot() string { return hostEnv().Root }
