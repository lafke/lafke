package advisory

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/lafke/lafke/internal/host/inventory"
)

// Plan lists the datasets a scan of this operating system reads, in the order they are
// downloaded. NVD is last because it only keeps scores for CVEs the others name.
func Plan(o inventory.OS) []string {
	var ids []string
	if id := DistroDataset(o); id != "" {
		ids = append(ids, id)
	}
	switch o.Family {
	case "darwin":
		ids = append(ids, "cve")
	case "windows":
		ids = append(ids, "msrc")
	}
	return append(ids, "nodejs", "go", "npm-tools", "dotnet", "eol", "kev", "epss", "nvd")
}

// Large reports a feed that is not downloaded unless the system needs it or the user
// names it: the CVE list is several hundred megabytes. macOS needs it for the operating
// system; elsewhere it only adds upstream Python, PHP, OpenSSL and git installs.
func Large(id string) bool { return id == "cve" }

// DistroDataset is the vendor dataset for a Linux distribution, or "" when lafke has
// no source for it.
func DistroDataset(o inventory.OS) string {
	if o.Family != "linux" {
		return ""
	}
	major, rest, _ := strings.Cut(o.Version, ".")
	minor, _, _ := strings.Cut(rest, ".")
	switch o.ID {
	case "debian":
		if safeName(o.Codename) {
			return "debian:" + o.Codename
		}
	case "ubuntu":
		if safeName(o.Version) {
			return "ubuntu:" + o.Version
		}
	case "alpine":
		if safeName(major) && safeName(minor) {
			return "alpine:v" + major + "." + minor
		}
	case "arch":
		return "arch"
	case "almalinux", "rocky", "rhel":
		if safeName(major) {
			return o.ID + ":" + major
		}
	case "opensuse-leap":
		if safeName(major) && safeName(minor) {
			return "opensuse:" + major + "." + minor
		}
	case "opensuse-tumbleweed":
		return "opensuse:tumbleweed"
	}
	return ""
}

// safeName keeps values from os-release from changing a URL or a file name.
func safeName(s string) bool {
	if s == "" || len(s) > 32 || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '.' && r != '-' {
			return false
		}
	}
	return true
}

// Fetch downloads one dataset. wanted limits the NVD dataset to these CVEs. A source
// that yields nothing is an error: an empty database would read as a clean host.
func (f *Fetcher) Fetch(ctx context.Context, id string, wanted map[string]bool) (Dataset, error) {
	kind, arg, _ := strings.Cut(id, ":")
	if arg != "" && !safeName(arg) && !(kind == "osv" && Libraries[arg] != "") {
		return Dataset{}, fmt.Errorf("invalid dataset %q", id)
	}
	if p := Policy(id); p.Use == Held {
		return Dataset{}, fmt.Errorf("%s: %w: %s", id, ErrHeld, p.Reason)
	}
	d := Dataset{Schema: Schema, ID: id, FetchedAt: f.Now().UTC(), out: f.sink}
	// A module of Microsoft's data is taken from the stored copy by position.
	if kind == "msrc" {
		d.out = nil
	}
	var err error
	f.stale, f.inputs = nil, nil
	switch kind {
	case "debian":
		err = f.debian(ctx, &d, arg)
	case "ubuntu":
		err = f.ubuntu(ctx, &d, arg)
	case "alpine":
		err = f.alpine(ctx, &d, arg)
	case "almalinux":
		err = f.errata(ctx, &d, "AlmaLinux", func(e string) bool { return e == "AlmaLinux:"+arg })
	case "rocky":
		err = f.errata(ctx, &d, "Rocky%20Linux", func(e string) bool { return e == "Rocky Linux:"+arg })
	case "rhel":
		err = f.errata(ctx, &d, "Red%20Hat", func(e string) bool { return rhelEcosystem(e, arg) })
	case "opensuse":
		name := "openSUSE:Leap " + arg
		if arg == "tumbleweed" {
			name = "openSUSE:Tumbleweed"
		}
		err = f.errata(ctx, &d, "openSUSE", func(e string) bool { return e == name })
	case "nodejs":
		err = f.nodejs(ctx, &d)
	case "go":
		err = f.golang(ctx, &d)
	case "npm-tools":
		err = f.npmTools(ctx, &d)
	case "dotnet":
		err = f.dotnet(ctx, &d)
	case "msrc":
		if arg != "" && arg != "all" {
			return Dataset{}, fmt.Errorf("unknown dataset %q: use msrc or msrc:all", id)
		}
		// Both are the Windows dataset; "all" only widens what it covers.
		d.ID = "msrc"
		err = f.msrc(ctx, &d, arg == "all")
	case "cve":
		err = f.cve(ctx, &d)
	case "osv":
		err = f.library(ctx, &d, arg)
	case "eol":
		err = f.eol(ctx, &d)
	case "kev":
		err = f.kev(ctx, &d)
	case "epss":
		err = f.epss(ctx, &d)
	case "nvd":
		err = f.nvd(ctx, &d, wanted)
	default:
		return Dataset{}, fmt.Errorf("unknown dataset %q", id)
	}
	if err != nil {
		return Dataset{}, err
	}
	if d.Len() == 0 {
		return Dataset{}, fmt.Errorf("%s: the source returned no usable data; its format may have changed", id)
	}
	// Errata must be present first: an unfixed list alone would read every fix as absent.
	if kind == "rocky" || kind == "rhel" || kind == "almalinux" || kind == "opensuse" {
		f.unfixedRPM(ctx, &d, kind, arg)
	}
	d.Gaps = append(d.Gaps, f.stale...)
	slices.SortFunc(d.Records, compareRecords)
	if d.out != nil && d.out.err != nil {
		return Dataset{}, fmt.Errorf("%s: write: %w", id, d.out.err)
	}
	return d, nil
}

func compareRecords(a, b Record) int {
	for _, c := range []int{strings.Compare(a.Package, b.Package), strings.Compare(a.ID, b.ID), strings.Compare(a.Introduced, b.Introduced), strings.Compare(a.Fixed, b.Fixed)} {
		if c != 0 {
			return c
		}
	}
	return 0
}

// CVEs collects the CVE identifiers the records name, into set.
func CVEs(d Dataset, set map[string]bool) {
	for _, r := range d.Records {
		for _, id := range append([]string{r.ID}, r.Aliases...) {
			if strings.HasPrefix(id, "CVE-") {
				set[id] = true
			}
		}
	}
}
