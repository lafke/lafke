package collector

import "testing"

func TestVendorOf(t *testing.T) {
	for _, c := range []struct {
		distro, vendor string
		own            bool
	}{
		{"almalinux", "AlmaLinux", true},
		{"almalinux", "AlmaLinux OS Foundation", true},
		{"rocky", "Rocky Enterprise Software Foundation", true},
		{"rhel", "Red Hat, Inc.", true},
		{"fedora", "Fedora Project", true},
		{"opensuse-leap", "openSUSE", true},
		// A related distribution's build of the same name is another package.
		{"almalinux", "Fedora Project", false},
		{"rocky", "Red Hat, Inc.", false},
		{"rhel", "Docker", false},
		{"fedora", "Fedora Copr - user example", false},
	} {
		if got := vendorOf(c.distro, c.vendor); got != c.own {
			t.Errorf("%s / %s: %v", c.distro, c.vendor, got)
		}
	}
}
