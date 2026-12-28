package collector

import "testing"

func TestRunningKernel(t *testing.T) {
	for _, c := range []struct {
		name, version, release string
		want                   bool
	}{
		{"kernel-core", "6.12.0-2.el10", "6.12.0-2.el10.x86_64", true},
		{"kernel-core", "6.12.0-1.el10", "6.12.0-2.el10.x86_64", false},
		{"kernel-rt-core", "5.14.0-1.el9", "5.14.0-1.el9.x86_64+rt", true},
		{"kernel-default", "6.12.0-160000.6.1", "6.12.0-160000.6-default", true},
		{"kernel-default", "6.12.0-160000.5.1", "6.12.0-160000.6-default", false},
		{"kernel-default", "6.12.0-160000.60.1", "6.12.0-160000.6-default", false},
		{"kernel-rt", "6.12.0-160000.6.1", "6.12.0-160000.6-default", false},
		{"kernel-devel", "6.12.0-2.el10", "6.12.0-2.el10.x86_64", false},
		{"kernel-default", "6.12.0-160000.6.1", "", false},
	} {
		if got := runningKernel(c.name, c.version, "x86_64", c.release); got != c.want {
			t.Errorf("%s %s on %q: %v", c.name, c.version, c.release, got)
		}
	}
}
