package matcher

import "github.com/lafke/lafke/internal/host/advisory"

// Allow reads a held source as if its terms permitted it, until the returned function
// is called. It keeps the matching of such a source tested while it is off.
func Allow(source string) func() {
	policy = func(id string) advisory.Source {
		if id == source {
			return advisory.Source{Use: advisory.Allowed}
		}
		return advisory.Policy(id)
	}
	return func() { policy = advisory.Policy }
}
