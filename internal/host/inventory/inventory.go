// Package inventory is the data model of a host: its operating system, the software
// installed on it, and how much of each could be read. It performs no I/O.
package inventory

import (
	"cmp"
	"slices"

	"github.com/lafke/lafke/internal/finding"
)

// Component kinds.
const (
	KindPackage     = "system-package"
	KindTool        = "tool"
	KindApplication = "application"
	KindUpdate      = "installed-update"
	// KindLibrary is a language package: one an application ships or depends on.
	KindLibrary = "library"
)

// SystemOrigin starts the origin of a tool that a distribution or the operating
// system provides, whose advisories therefore decide what is fixed.
const SystemOrigin = "system:"

// Check states. Failed means a check that should have run could not, so the scan is
// incomplete. Unchecked means lafke does not support it on this host. Neither may be
// read as "nothing found".
const (
	StatusComplete  = "complete"
	StatusUnchecked = "unchecked"
	StatusFailed    = "failed"
)

// OS describes the running operating system. It carries no host name or user name.
type OS struct {
	// Family is linux, darwin or windows.
	Family string `json:"family"`
	// ID is the distribution, such as debian or ubuntu; macos or windows elsewhere.
	ID       string `json:"id"`
	IDLike   string `json:"idLike,omitempty"`
	Name     string `json:"name,omitempty"`
	Version  string `json:"version,omitempty"`
	Codename string `json:"codename,omitempty"`
	// Build is the full build number, such as 10.0.26100.6899 or 24D81.
	Build  string `json:"build,omitempty"`
	Kernel string `json:"kernel,omitempty"`
	Arch   string `json:"arch"`
	// Variant is the Windows installation type: Client, Server or Server Core.
	Variant   string `json:"variant,omitempty"`
	Container bool   `json:"container,omitempty"`
}

// Component is one installed piece of software. Several versions of the same software
// are several components.
type Component struct {
	Kind string
	// Ecosystem says whose version rules and advisories apply: deb, rpm, apk, alpm,
	// tool, brew, windows-app or macos-app.
	Ecosystem string
	Name      string
	Version   string
	// Source and SourceVersion name the source package distributions track
	// advisories under. They default to Name and Version.
	Source        string
	SourceVersion string
	// BuildSource is the source package an rpm was built from. It is kept apart from
	// Source because AlmaLinux and Rocky errata name binary packages.
	BuildSource string
	Arch        string
	// Origin says who installed it: a distribution package, a version manager, or a
	// manual install. It decides whose advisories are authoritative.
	Origin string
	Paths  []string
	// Foreign marks a package from a third-party repository. A distribution's
	// advisories for the same name do not describe it.
	Foreign bool
	// Running marks the running kernel's image package.
	Running bool
	// Evidence says how the version was determined.
	Evidence string
	// License is what the package's own metadata declares, unverified.
	License string
	// SHA256 is the hex digest of the file the component was read from, when the
	// file is the component.
	SHA256 string
}

// SourceName is the name advisories are looked up by.
func (c Component) SourceName() string { return cmp.Or(c.Source, c.Name) }

// Upstream is the version advisories are compared with.
func (c Component) Upstream() string { return cmp.Or(c.SourceVersion, c.Version) }

// Check records whether one part of the scan ran.
type Check = finding.Check

// Inventory is everything collected from a host.
type Inventory struct {
	OS         OS
	Components []Component
	Checks     []Check
}

// Record appends a check.
func (i *Inventory) Record(name, status, detail string) {
	i.Checks = append(i.Checks, Check{Name: name, Status: status, Detail: detail})
}

// Normalize merges components that are the same install seen twice (the same version of
// a tool reached through two paths) and orders them so reports are stable.
func (i *Inventory) Normalize() {
	slices.SortStableFunc(i.Components, compare)
	out := i.Components[:0]
	for _, c := range i.Components {
		if n := len(out); n > 0 && compare(out[n-1], c) == 0 {
			last := &out[n-1]
			for _, p := range c.Paths {
				if !slices.Contains(last.Paths, p) {
					last.Paths = append(last.Paths, p)
				}
			}
			last.Running = last.Running || c.Running
			continue
		}
		out = append(out, c)
	}
	i.Components = out
}

func compare(a, b Component) int {
	return cmp.Or(
		cmp.Compare(a.Ecosystem, b.Ecosystem),
		cmp.Compare(a.Name, b.Name),
		cmp.Compare(a.Version, b.Version),
		cmp.Compare(a.Arch, b.Arch),
		cmp.Compare(a.Origin, b.Origin),
	)
}

// KernelImage reports an rpm package that holds a kernel or its modules, several
// versions of which are installed side by side.
func KernelImage(name string) bool {
	switch name {
	case "kernel", "kernel-core", "kernel-modules", "kernel-modules-core", "kernel-modules-extra",
		"kernel-rt", "kernel-rt-core", "kernel-rt-modules", "kernel-rt-modules-core", "kernel-rt-modules-extra",
		"kernel-default", "kernel-64kb":
		return true
	}
	return false
}
