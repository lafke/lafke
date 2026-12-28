package inventory

import (
	"strings"

	"github.com/lafke/lafke/internal/sbom"
)

// PURL is the Package URL of a component found on a system described by o. It is ""
// for what has no package identity, such as an installed update.
func PURL(c Component, o OS) string {
	name, version := c.Name, c.Version
	distro := ""
	if o.ID != "" && o.Version != "" {
		distro = o.ID + "-" + o.Version
	}
	switch c.Kind {
	case KindLibrary:
		switch c.Ecosystem {
		case "npm":
			return sbom.PackageURL("npm", strings.SplitN(name, "/", 2), version, nil)
		case "pypi":
			return sbom.PackageURL("pypi", []string{strings.ToLower(strings.ReplaceAll(name, "_", "-"))}, version, nil)
		case "maven":
			return sbom.PackageURL("maven", strings.SplitN(name, ":", 2), version, nil)
		case "golang":
			return sbom.PackageURL("golang", strings.Split(name, "/"), version, nil)
		case "composer":
			return sbom.PackageURL("composer", strings.Split(strings.ToLower(name), "/"), version, nil)
		case "cargo", "nuget", "gem":
			return sbom.PackageURL(c.Ecosystem, []string{name}, version, nil)
		}
		return sbom.PackageURL("generic", []string{name}, version, nil)
	case KindPackage:
		switch c.Ecosystem {
		case "deb", "apk", "rpm", "alpm":
			epoch := ""
			if e, rest, ok := strings.Cut(version, ":"); ok && c.Ecosystem == "rpm" {
				epoch, version = e, rest
			}
			source := ""
			if c.Source != "" && c.Source != name {
				source = c.Source
			}
			return sbom.PackageURL(c.Ecosystem, []string{o.ID, name}, version,
				map[string]string{"arch": c.Arch, "distro": distro, "epoch": epoch, "upstream": source})
		}
		return sbom.PackageURL("generic", []string{name}, version, nil)
	case KindTool, KindApplication:
		return sbom.PackageURL("generic", []string{name}, version, nil)
	}
	return ""
}
