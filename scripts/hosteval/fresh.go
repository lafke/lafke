package main

import (
	"encoding/json"
	"os"
	"slices"
)

// collectFresh writes cases from packages, years and releases the earlier sets did
// not sample, leaving out every package and CVE pair they hold. The set is frozen
// when it is written: once a change is made because of one of its cases, it measures
// regressions and no longer anything unseen.
func collectFresh(path string, earlier ...string) error {
	heldOutPackages = []string{"haproxy", "redis", "httpd", "apache2", "mariadb", "ruby", "ruby3.2", "php", "php8.3", "php83",
		"grub2", "grub", "avahi", "tigervnc", "fontforge", "python3", "python3.12", "go", "golang", "openvpn", "dovecot",
		"busybox", "thunderbird", "webkit2gtk3"}
	heldOutSUSEYear, heldOutPublished, heldOutUbuntuName = "2026", "2024-01-01..2024-12-31", [2]string{"24.04", "noble"}
	seen := map[[2]string]bool{}
	for _, file := range earlier {
		raw, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		var cases []independentCase
		if err := json.Unmarshal(raw, &cases); err != nil {
			return err
		}
		for _, c := range cases {
			seen[[2]string{c.Package, c.CVE}] = true
		}
	}
	all, err := heldOutSources()
	if err != nil {
		return err
	}
	return writeCases(path, slices.DeleteFunc(all, func(c independentCase) bool { return seen[[2]string{c.Package, c.CVE}] }))
}
