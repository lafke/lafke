package main

// The held-out cases were collected after the matcher changes they measure, from
// packages the independent set does not use and from publications lafke does not read:
//
//	RHEL 9 and 10    Red Hat Security Data API     (lafke: OVAL, CSAF VEX, OSV)
//	Ubuntu 22.04     Ubuntu CVE API                (lafke: OSV)
//	AlmaLinux 9      errata.almalinux.org          (lafke: OSV)
//	Rocky Linux 9    errata.rockylinux.org API     (lafke: OSV)
//	openSUSE 16.0    SUSE CSAF VEX per CVE         (lafke: OVAL, OSV)
//	Alpine 3.20      APKBUILD secfixes in aports   (lafke: secdb)
//	Libraries        GitHub Advisory Database API  (lafke: OSV)
//
// Several are the same vendor's judgment published another way, so this measures
// lafke's reading and version comparison, not whether the vendor is right.

import (
	"bufio"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/lafke/lafke/internal/host/inventory"
)

// Source package names. A distribution that does not ship one yields no case.
var heldOutPackages = []string{"nginx", "postgresql", "samba", "libtiff", "freetype", "dbus", "cups", "rsync", "nss",
	"unbound", "squid", "libssh", "ghostscript", "wget", "libpng"}

const perHeldOut = 6

// What a collection samples. collectFresh changes these to sample elsewhere.
var (
	heldOutSUSEYear   = "2025"
	heldOutPublished  = "2025-01-01..2026-06-30"
	heldOutUbuntuName = [2]string{"22.04", "jammy"}
)

var cveID = regexp.MustCompile(`^CVE-\d{4}-\d+$`)

func linux(id, version, codename string) inventory.OS {
	return inventory.OS{Family: "linux", ID: id, Version: version, Codename: codename, Arch: "amd64"}
}

func heldOutRHEL(release, version string) ([]independentCase, error) {
	const api = "https://access.redhat.com/hydra/rest/securitydata/"
	cpe := regexp.MustCompile(`^cpe:/[ao]:redhat:enterprise_linux:` + release + `(\.\d+)?(::|$)`)
	var out []independentCase
	for _, sample := range heldOutPackages {
		pkg := cmp.Or(map[string]string{"libtiff": "libtiff", "postgresql": "postgresql" + map[string]string{"9": "", "10": "16"}[release]}[sample], sample)
		var list []struct{ CVE string }
		if err := get(api+"cve.json?after=2025-01-01&per_page=500&package="+url.QueryEscape(pkg), &list); err != nil {
			return nil, err
		}
		var ids []string
		for _, l := range list {
			ids = append(ids, l.CVE)
		}
		var open []independentCase
		latest, latestDate := "", ""
		for _, id := range spread(ids, perHeldOut) {
			var doc struct {
				Releases []struct {
					CPE     string `json:"cpe"`
					Package string `json:"package"`
					Date    string `json:"release_date"`
				} `json:"affected_release"`
				States []struct {
					CPE   string `json:"cpe"`
					Name  string `json:"package_name"`
					State string `json:"fix_state"`
				} `json:"package_state"`
			}
			source := api + "cve/" + id + ".json"
			if err := get(source, &doc); err != nil {
				return nil, err
			}
			c := independentCase{OS: linux("rhel", version, ""), Ecosystem: "rpm", Package: pkg, CVE: id, Source: source}
			for _, r := range doc.Releases {
				evr, ok := strings.CutPrefix(r.Package, pkg+"-")
				if !ok || !cpe.MatchString(r.CPE) || evr == "" || evr[0] < '0' || evr[0] > '9' || strings.Contains(evr, ".module") {
					continue
				}
				v, _, _ := strings.Cut(evr, "-")
				c.Area, c.Basis = "rhel"+release+" fixed", "fixed in "+r.Package
				out = append(out, fixedAt(c, evr, v+"-0.el"+release)...)
				if r.Date > latestDate {
					latest, latestDate = evr, r.Date
				}
				break
			}
			for _, s := range doc.States {
				if s.Name != pkg || !cpe.MatchString(s.CPE) {
					continue
				}
				c.Area, c.Basis = "rhel"+release+" unfixed", "fix_state "+s.State
				switch s.State {
				case "Affected", "Will not fix", "Fix deferred", "Out of support scope":
					c.Want = vulnerable
				case "Not affected":
					c.Want = fixed
				case "Under investigation":
					c.Want = unknown
				default:
					continue
				}
				open = append(open, c)
				break
			}
		}
		// A state names no version. Without a fixed build in the sample, a version
		// newer than any the release has had stands in.
		for _, c := range open {
			c.Version = cmp.Or(latest, "999-1.el"+release)
			out = append(out, c)
		}
	}
	return out, nil
}

func heldOutUbuntu() ([]independentCase, error) {
	release, codename := heldOutUbuntuName[0], heldOutUbuntuName[1]
	system := linux("ubuntu", release, codename)
	var out []independentCase
	for _, sample := range heldOutPackages {
		pkg := cmp.Or(map[string]string{"postgresql": "postgresql-14", "libtiff": "tiff", "libpng": "libpng1.6"}[sample], sample)
		var doc struct {
			CVEs []struct {
				ID       string `json:"id"`
				Packages []struct {
					Name     string `json:"name"`
					Statuses []struct {
						Release     string `json:"release_codename"`
						Status      string `json:"status"`
						Description string `json:"description"`
					} `json:"statuses"`
				} `json:"packages"`
			} `json:"cves"`
		}
		if err := get("https://ubuntu.com/security/cves.json?order=descending&sort_by=published&limit=20&offset=10&package="+url.QueryEscape(pkg), &doc); err != nil {
			return nil, err
		}
		var ids []string
		for _, c := range doc.CVEs {
			ids = append(ids, c.ID)
		}
		picked := map[string]bool{}
		for _, id := range spread(ids, perHeldOut) {
			picked[id] = true
		}
		latest, newest := "", ""
		var open []independentCase
		for _, cve := range doc.CVEs {
			for _, p := range cve.Packages {
				for _, s := range p.Statuses {
					if p.Name != pkg || s.Release != codename {
						continue
					}
					c := independentCase{OS: system, Ecosystem: "deb", Package: pkg, CVE: cve.ID,
						Basis: strings.TrimSpace(s.Status + " " + s.Description), Source: "https://ubuntu.com/security/" + cve.ID}
					version := strings.TrimSpace(s.Description)
					if s.Status == "released" && version != "" && !strings.Contains(version, " ") {
						if cve.ID > newest {
							latest, newest = version, cve.ID
						}
						if picked[cve.ID] {
							c.Area = "ubuntu" + release + " fixed"
							out = append(out, fixedAt(c, version, version+"~")...)
						}
						continue
					}
					switch s.Status {
					case "needed", "deferred", "pending", "in-progress":
						c.Want = vulnerable
					case "not-affected":
						c.Want = fixed
					case "needs-triage":
						c.Want = unknown
					default:
						continue
					}
					if picked[cve.ID] {
						c.Area = "ubuntu" + release + " unfixed"
						open = append(open, c)
					}
				}
			}
		}
		for _, c := range open {
			if latest != "" {
				c.Version = latest
				out = append(out, c)
			}
		}
	}
	return out, nil
}

func heldOutAlmaLinux() ([]independentCase, error) {
	const source = "https://errata.almalinux.org/9/errata.json"
	var errata []struct {
		References []struct{ Type, ID string } `json:"references"`
		Pkglist    struct {
			Packages []struct{ Name, Epoch, Version, Release string } `json:"packages"`
		} `json:"pkglist"`
		ID string `json:"updateinfo_id"`
	}
	if err := get(source, &errata); err != nil {
		return nil, err
	}
	var out []independentCase
	for _, pkg := range heldOutPackages {
		versions, disputed := map[string]string{}, map[string]bool{}
		for _, e := range errata {
			for _, p := range e.Pkglist.Packages {
				if p.Name != pkg || strings.Contains(p.Release, ".module") {
					continue
				}
				for _, r := range e.References {
					if r.Type == "cve" && cveID.MatchString(r.ID) {
						evr := p.Version + "-" + p.Release
						if p.Epoch != "0" && p.Epoch != "" {
							evr = p.Epoch + ":" + evr
						}
						disputed[r.ID] = disputed[r.ID] || versions[r.ID] != "" && versions[r.ID] != evr
						versions[r.ID] = evr
					}
				}
			}
		}
		maps.DeleteFunc(versions, func(id, _ string) bool { return disputed[id] })
		for _, id := range spread(slices.Collect(maps.Keys(versions)), perHeldOut) {
			evr := versions[id]
			v, _, _ := strings.Cut(evr, "-")
			c := independentCase{Area: "alma9 fixed", OS: linux("almalinux", "9.6", ""), Ecosystem: "rpm", Package: pkg, CVE: id,
				Basis: "fixed in " + pkg + "-" + evr, Source: source}
			out = append(out, fixedAt(c, evr, v+"-0.el9")...)
		}
	}
	return out, nil
}

func heldOutRocky() ([]independentCase, error) {
	const api = "https://errata.rockylinux.org/api/v2/advisories?filters.product=Rocky%20Linux%209&size=100&filters.keyword="
	var out []independentCase
	for _, pkg := range heldOutPackages {
		var doc struct {
			Advisories []struct {
				CVEs []struct{ Name string } `json:"cves"`
				RPMs map[string]struct {
					NVRAs []string `json:"nvras"`
				} `json:"rpms"`
			} `json:"advisories"`
		}
		source := api + url.QueryEscape(pkg)
		if err := get(source, &doc); err != nil {
			return nil, err
		}
		nvra := regexp.MustCompile(`^` + regexp.QuoteMeta(pkg) + `-(\d+:)?([^-]+)-([^-]+)\.(x86_64|noarch)\.rpm$`)
		versions, disputed := map[string]string{}, map[string]bool{}
		for _, a := range doc.Advisories {
			for _, name := range a.RPMs["Rocky Linux 9"].NVRAs {
				m := nvra.FindStringSubmatch(name)
				if m == nil || strings.Contains(m[3], ".module") {
					continue
				}
				evr := strings.TrimPrefix(m[1], "0:") + m[2] + "-" + m[3]
				for _, c := range a.CVEs {
					disputed[c.Name] = disputed[c.Name] || versions[c.Name] != "" && versions[c.Name] != evr
					versions[c.Name] = evr
				}
			}
		}
		maps.DeleteFunc(versions, func(id, _ string) bool { return disputed[id] })
		for _, id := range spread(slices.Collect(maps.Keys(versions)), perHeldOut) {
			evr := versions[id]
			v, _, _ := strings.Cut(evr, "-")
			c := independentCase{Area: "rocky9 fixed", OS: linux("rocky", "9.6", ""), Ecosystem: "rpm", Package: pkg, CVE: id,
				Basis: "fixed in " + pkg + "-" + evr, Source: source}
			out = append(out, fixedAt(c, evr, v+"-0.el9")...)
		}
	}
	return out, nil
}

// heldOutSUSE takes every CVE SUSE's VEX documents of 2025 name for the sample, in
// steps through the directory listing, until each status has enough cases.
func heldOutSUSE() ([]independentCase, error) {
	dir := "https://ftp.suse.com/pub/projects/security/csaf-vex/" + heldOutSUSEYear + "/"
	res, err := (&http.Client{Timeout: 5 * time.Minute}).Get(dir)
	if err != nil {
		return nil, err
	}
	listing, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
	res.Body.Close()
	if err != nil {
		return nil, err
	}
	var files []string
	for _, m := range regexp.MustCompile(`href="(cve-`+heldOutSUSEYear+`-\d+\.json)"`).FindAllStringSubmatch(string(listing), -1) {
		files = append(files, m[1])
	}
	var out []independentCase
	perPkg := map[string]int{}
	for _, file := range spread(files, 400) {
		var doc struct {
			Vulnerabilities []struct {
				CVE    string              `json:"cve"`
				Status map[string][]string `json:"product_status"`
			} `json:"vulnerabilities"`
		}
		if err := get(dir+file, &doc); err != nil {
			return nil, err
		}
		for _, v := range doc.Vulnerabilities {
			for _, status := range []string{"recommended", "known_affected"} {
				for _, product := range v.Status[status] {
					name, ok := strings.CutPrefix(product, "openSUSE Leap 16.0:")
					if !ok {
						continue
					}
					c := independentCase{OS: linux("opensuse-leap", "16.0", ""), Ecosystem: "rpm", CVE: v.CVE, Source: dir + file}
					parts := strings.Split(name, "-")
					if status == "known_affected" && slices.ContainsFunc(v.Status["recommended"], func(p string) bool {
						return strings.HasPrefix(p, "openSUSE Leap 16.0:")
					}) {
						continue
					}
					if status == "known_affected" {
						c.Area, c.Package, c.Version, c.Want = "opensuse16 unfixed", name, "999-1.1", vulnerable
						c.Basis = "known_affected " + product
					} else {
						if len(parts) < 3 {
							continue
						}
						c.Area, c.Package = "opensuse16 fixed", strings.Join(parts[:len(parts)-2], "-")
						c.Basis = "fixed in " + product
					}
					// One product per CVE and status, and a few per package.
					key := c.Area + c.Package
					if perPkg[key] >= 2 || perPkg[c.Area] >= 60 || slices.ContainsFunc(out, func(o independentCase) bool { return o.CVE == c.CVE && o.Area == c.Area }) {
						continue
					}
					perPkg[key]++
					perPkg[c.Area]++
					if status == "known_affected" {
						out = append(out, c)
					} else {
						version, release := parts[len(parts)-2], parts[len(parts)-1]
						out = append(out, fixedAt(c, version+"-"+release, "0.0.1-1")...)
					}
				}
			}
		}
	}
	return out, nil
}

func heldOutAlpine() ([]independentCase, error) {
	var out []independentCase
	for _, sample := range heldOutPackages {
		pkg := cmp.Or(map[string]string{"libtiff": "tiff", "postgresql": "postgresql16"}[sample], sample)
		var res *http.Response
		var source string
		for _, repo := range []string{"main", "community"} {
			source = "https://gitlab.alpinelinux.org/alpine/aports/-/raw/3.20-stable/" + repo + "/" + pkg + "/APKBUILD"
			r, err := (&http.Client{Timeout: time.Minute}).Get(source)
			if err != nil {
				return nil, err
			}
			if r.StatusCode == http.StatusOK {
				res = r
				break
			}
			r.Body.Close()
		}
		if res == nil {
			continue
		}
		versions, disputed := map[string]string{}, map[string]bool{}
		lines, in, version := bufio.NewScanner(io.LimitReader(res.Body, 1<<20)), false, ""
		for lines.Scan() {
			line := lines.Text()
			switch {
			case strings.HasPrefix(line, "# secfixes:"):
				in = true
			case !in:
			case !strings.HasPrefix(line, "#"):
				in = false
			default:
				text := strings.TrimSpace(strings.TrimPrefix(line, "#"))
				if v, ok := strings.CutSuffix(text, ":"); ok {
					version = v
				} else if id, ok := strings.CutPrefix(text, "- "); ok {
					if id, _, _ = strings.Cut(id, " "); cveID.MatchString(id) && version != "0" {
						disputed[id] = disputed[id] || versions[id] != "" && versions[id] != version
						versions[id] = version
					}
				}
			}
		}
		res.Body.Close()
		maps.DeleteFunc(versions, func(id, _ string) bool { return disputed[id] })
		for _, id := range spread(slices.Collect(maps.Keys(versions)), perHeldOut) {
			v := versions[id]
			upstream, _, _ := strings.Cut(v, "-r")
			c := independentCase{Area: "alpine3.20 fixed", OS: linux("alpine", "3.20.3", ""), Ecosystem: "apk", Package: pkg, CVE: id,
				Basis: "secfixes " + v, Source: source}
			out = append(out, fixedAt(c, v, upstream+"_alpha-r0")...)
		}
	}
	return out, nil
}

var semver = regexp.MustCompile(`^\d+\.\d+\.\d+$`)

// heldOutLibraries takes the newest reviewed advisories of each ecosystem whose first
// vulnerable range has a release number at both ends.
func heldOutLibraries() ([]independentCase, error) {
	ecosystems := map[string]string{"npm": "npm", "pip": "pypi", "go": "golang", "maven": "maven", "rust": "cargo", "nuget": "nuget"}
	var out []independentCase
	for _, name := range slices.Sorted(maps.Keys(ecosystems)) {
		var list []struct {
			CVE             string `json:"cve_id"`
			URL             string `json:"html_url"`
			Withdrawn       string `json:"withdrawn_at"`
			Vulnerabilities []struct {
				Package struct{ Ecosystem, Name string } `json:"package"`
				Range   string                           `json:"vulnerable_version_range"`
				Patched string                           `json:"first_patched_version"`
			} `json:"vulnerabilities"`
		}
		if err := get("https://api.github.com/advisories?type=reviewed&per_page=100&sort=published&published="+heldOutPublished+"&ecosystem="+name, &list); err != nil {
			return nil, err
		}
		taken := 0
		for _, a := range list {
			if a.Withdrawn != "" || !cveID.MatchString(a.CVE) || taken >= 25 {
				continue
			}
			for _, v := range a.Vulnerabilities {
				// Only one range of the package, so no other branch changes the answer.
				same := 0
				for _, o := range a.Vulnerabilities {
					if o.Package.Name == v.Package.Name {
						same++
					}
				}
				if v.Package.Ecosystem != name || same != 1 || !semver.MatchString(v.Patched) {
					continue
				}
				older := "0.0.1"
				if from, ok := strings.CutPrefix(v.Range, ">= "); ok {
					older, _, _ = strings.Cut(from, ",")
				} else if exact, ok := strings.CutPrefix(v.Range, "= "); ok {
					older = exact
				}
				c := independentCase{Area: "lib " + ecosystems[name], OS: linux("debian", "13", "trixie"), Ecosystem: ecosystems[name],
					Package: v.Package.Name, CVE: a.CVE, Basis: "range " + v.Range + ", patched " + v.Patched, Source: a.URL}
				out = append(out, fixedAt(c, v.Patched, older)...)
				taken++
				break
			}
		}
	}
	return out, nil
}

// collectHeldOut writes the held-out cases.
func collectHeldOut(path string) error {
	all, err := heldOutSources()
	if err != nil {
		return err
	}
	return writeCases(path, all)
}

func heldOutSources() ([]independentCase, error) {
	var all []independentCase
	for _, source := range []struct {
		name    string
		collect func() ([]independentCase, error)
	}{
		{"rhel9", func() ([]independentCase, error) { return heldOutRHEL("9", "9.6") }},
		{"rhel10", func() ([]independentCase, error) { return heldOutRHEL("10", "10.1") }},
		{"ubuntu", heldOutUbuntu},
		{"almalinux", heldOutAlmaLinux},
		{"rocky", heldOutRocky},
		{"opensuse", heldOutSUSE},
		{"alpine", heldOutAlpine},
		{"libraries", heldOutLibraries},
	} {
		cases, err := source.collect()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", source.name, err)
		}
		fmt.Printf("%s: %d cases\n", source.name, len(cases))
		all = append(all, cases...)
	}
	return all, nil
}

func writeCases(path string, all []independentCase) error {
	var b strings.Builder
	b.WriteString("[\n")
	for i, c := range all {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		b.Write(raw)
		if i < len(all)-1 {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
	}
	b.WriteString("]\n")
	fmt.Printf("%d cases\n", len(all))
	return os.WriteFile(path, []byte(b.String()), 0o644)
}
