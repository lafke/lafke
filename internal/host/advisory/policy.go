package advisory

import (
	"errors"
	"strings"
)

// What lafke may do with a source. It is decided from the terms its publisher states,
// never from what a user asks for.
const (
	// Allowed: a stated data license or term permits fetching, keeping and using the data.
	Allowed = "allowed"
	// Conditional: permitted under a restriction lafke keeps, which is that each user
	// fetches from the publisher and nothing is redistributed.
	Conditional = "conditional"
	// Held: no terms for the data were found, so it is neither fetched nor read.
	Held = "held"
)

// PolicyChecked is the day the terms below were last read.
const PolicyChecked = "2026-12-28"

// ErrHeld marks a source lafke does not use.
var ErrHeld = errors.New("this source is held")

// Source is what is known about the terms of one dataset.
type Source struct {
	Use string
	// License is what the publisher states for the data, not for its software.
	License string
	// Terms is where that is stated.
	Terms string
	// Attribution is the notice the terms ask for.
	Attribution string
	// Reason says why a source is not simply allowed.
	Reason string
}

const (
	osvLicenses = "https://google.github.io/osv.dev/data/"
	nvdNotice   = "This product uses the NVD API but is not endorsed or certified by the NVD."
	epssNotice  = "EPSS scores are from FIRST, https://www.first.org/epss/"
	cveNotice   = "CVE is a registered trademark of The MITRE Corporation; records are used under the CVE terms of use."
)

var sources = map[string]Source{
	"debian": {Use: Allowed, License: "CC-BY-4.0", Attribution: "Debian security data as converted by OSV.dev.",
		Terms: "https://github.com/google/osv.dev/blob/master/vulnfeeds/DATA_LICENSE.md"},
	"ubuntu":    {Use: Allowed, License: "CC-BY-SA-4.0", Terms: osvLicenses, Attribution: "Canonical, Ubuntu security data."},
	"alpine":    {Use: Allowed, License: "CC-BY-SA-4.0", Terms: "https://secdb.alpinelinux.org/license.txt", Attribution: "Alpine Linux secdb."},
	"almalinux": {Use: Allowed, License: "MIT, CC-BY-4.0", Terms: osvLicenses, Attribution: "AlmaLinux OS Foundation errata; Red Hat security data."},
	"rocky":     {Use: Allowed, License: "CC-BY-4.0", Terms: "https://errata.rockylinux.org/", Attribution: "Rocky Enterprise Software Foundation errata."},
	"rhel":      {Use: Allowed, License: "CC-BY-4.0", Terms: "https://access.redhat.com/security/data", Attribution: "Red Hat security data."},
	"opensuse": {Use: Allowed, License: "CC-BY-4.0", Terms: "https://ftp.suse.com/pub/projects/security/oval/LICENSE",
		Attribution: "SUSE security data."},
	"arch": {Use: Held, Terms: "https://security.archlinux.org/",
		Reason: "the Arch security tracker states no license for its data; the MIT license in its repository covers the software"},
	"msrc": {Use: Held, Terms: "https://learn.microsoft.com/en-us/legal/microsoft-apis/terms-of-use",
		Reason: "Microsoft states no license for its update data, and the Microsoft APIs Terms of Use forbid using API data " +
			"to identify vulnerabilities, so Windows operating system vulnerabilities are not checked"},
	"cve":       {Use: Allowed, License: "CVE Terms of Use", Terms: "https://www.cve.org/legal/termsofuse", Attribution: cveNotice},
	"nodejs":    {Use: Allowed, License: "MIT", Terms: "https://github.com/nodejs/security-wg/blob/main/LICENSE.md", Attribution: "Node.js Foundation."},
	"go":        {Use: Allowed, License: "CC-BY-4.0", Terms: osvLicenses, Attribution: "Go vulnerability database."},
	"npm-tools": {Use: Allowed, License: "CC-BY-4.0", Terms: osvLicenses, Attribution: "GitHub Advisory Database through OSV.dev."},
	"dotnet":    {Use: Allowed, License: "MIT", Terms: "https://github.com/dotnet/core/blob/main/LICENSE.TXT", Attribution: ".NET Foundation."},
	"osv": {Use: Allowed, License: "CC-BY-4.0, CC0-1.0, MIT or Apache-2.0 by contributing database", Terms: osvLicenses,
		Attribution: "OSV.dev and the databases it aggregates."},
	"eol": {Use: Allowed, License: "MIT", Terms: "https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE", Attribution: "endoflife.date contributors."},
	"kev": {Use: Allowed, License: "CC0-1.0", Terms: "https://www.cisa.gov/sites/default/files/licenses/kev/license.txt"},
	"epss": {Use: Conditional, License: "free to use, attribution requested", Terms: "https://www.first.org/epss/faq", Attribution: epssNotice,
		Reason: "no license grants redistribution"},
	"nvd": {Use: Allowed, License: "NVD API Terms of Use", Terms: "https://nvd.nist.gov/developers/terms-of-use", Attribution: nvdNotice},
}

// Policy is what applies to a dataset. A source nobody has read the terms of is held.
func Policy(id string) Source {
	kind, _, _ := strings.Cut(id, ":")
	if s, ok := sources[kind]; ok {
		return s
	}
	return Source{Use: Held, Reason: "its terms have not been reviewed"}
}
