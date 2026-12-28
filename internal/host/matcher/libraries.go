package matcher

import (
	"fmt"
	"slices"
	"strings"

	"github.com/lafke/lafke/internal/host/advisory"
	"github.com/lafke/lafke/internal/host/inventory"
)

// libraryOrder names how each ecosystem orders versions.
var libraryOrder = map[string]string{
	"npm": "tool", "golang": "tool", "cargo": "tool", "nuget": "nuget", "composer": "tool",
	"pypi": "pypi", "maven": "maven", "gem": "gem",
}

// libraries matches language packages, wherever they were found: in an archive, a
// binary, a container image or a directory.
func (m *matcher) libraries() {
	groups := map[string][]inventory.Component{}
	var order []string
	for _, c := range m.inv.Components {
		if c.Kind != inventory.KindLibrary {
			continue
		}
		if advisory.LibraryDataset(c.Ecosystem) == "" {
			m.skip("no advisory source for "+c.Ecosystem+" packages", c.Name)
			continue
		}
		if c.Version == "" {
			m.skip("the version is not recorded", c.Name)
			continue
		}
		key := c.Ecosystem + ":" + advisory.PackageName(c.Ecosystem, c.Name) + "@" + c.Version
		if groups[key] == nil {
			order = append(order, key)
		}
		groups[key] = append(groups[key], c)
	}
	slices.Sort(order)
	for _, key := range order {
		copies := groups[key]
		c := copies[0]
		id := advisory.LibraryDataset(c.Ecosystem)
		if m.dataset(id, true) == nil {
			continue
		}
		var paths []string
		for _, x := range copies {
			for _, p := range x.Paths {
				if !slices.Contains(paths, p) {
					paths = append(paths, p)
				}
			}
		}
		name := advisory.PackageName(c.Ecosystem, c.Name)
		version := c.Version
		if c.Ecosystem == "golang" {
			version = strings.TrimSuffix(strings.TrimPrefix(version, "v"), "+incompatible")
		}
		m.evaluate(target{
			dataset: id, ecosystem: libraryOrder[c.Ecosystem], version: version, name: c.Name,
			subject: inventory.PURL(c, m.inv.OS), arch: c.Arch, evidence: c.Evidence, paths: paths,
			remedy: func(fixed string) string {
				return fmt.Sprintf("Update the %s dependency %s to %s or later and rebuild.", c.Ecosystem, c.Name, fixed)
			},
		}, m.records(id, name))
	}
}
