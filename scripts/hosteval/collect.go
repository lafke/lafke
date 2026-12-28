package main

// The independent cases take their labels from feeds lafke host does not match
// against: the Red Hat Security Data API (lafke reads Red Hat's OVAL and the OSV
// errata), Ubuntu's CVE API (lafke reads the OSV export) and the Debian security
// tracker (lafke reads the OSV export). The packages and the selection rule are
// fixed here, so no case is chosen by what lafke answers.

import (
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

var (
	samplePackages = []string{"openssl", "curl", "glibc", "openssh", "sudo", "sqlite", "libxml2", "expat", "zlib", "gnutls",
		"systemd", "vim", "git", "bind", "krb5", "libarchive", "pam", "bash", "tar", "gzip"}
	rhelCPE = regexp.MustCompile(`^cpe:/[ao]:redhat:enterprise_linux:9(::|$)`)
)

const perPackage = 8

type independentCase struct {
	Area      string       `json:"area"`
	OS        inventory.OS `json:"os"`
	Ecosystem string       `json:"ecosystem"`
	Package   string       `json:"package"`
	Version   string       `json:"version"`
	CVE       string       `json:"cve"`
	Want      string       `json:"want"`
	// Basis is what the vendor's feed says, in its own words.
	Basis  string `json:"basis"`
	Source string `json:"source"`
}

// spread picks up to n of the sorted values, evenly spaced.
func spread(values []string, n int) []string {
	slices.Sort(values)
	if len(values) <= n {
		return values
	}
	var out []string
	for i := range n {
		out = append(out, values[i*len(values)/n])
	}
	return out
}

// get fetches a document, trying again when the service is busy.
func get(address string, into any) error {
	var err error
	for attempt := range 8 {
		time.Sleep(time.Duration(attempt) * 5 * time.Second)
		if err = request(address, into); err == nil {
			return nil
		}
	}
	return err
}

func request(address string, into any) error {
	req, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "lafke-hosteval")
	res, err := (&http.Client{Timeout: 2 * time.Minute}).Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", address, res.Status)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 64<<20)).Decode(into)
}

// fixedAt returns the case pair for a version the vendor names as fixed: that
// version, and one that sorts just before it.
func fixedAt(c independentCase, version, older string) []independentCase {
	after, before := c, c
	after.Version, after.Want = version, fixed
	before.Version, before.Want = older, vulnerable
	return []independentCase{after, before}
}

func collectRHEL() ([]independentCase, error) {
	const api = "https://access.redhat.com/hydra/rest/securitydata/"
	system := inventory.OS{Family: "linux", ID: "rhel", Version: "9.6", Arch: "amd64"}
	var out []independentCase
	for _, pkg := range samplePackages {
		var list []struct{ CVE string }
		if err := get(api+"cve.json?after=2025-01-01&per_page=500&package="+url.QueryEscape(pkg), &list); err != nil {
			return nil, err
		}
		var ids []string
		for _, l := range list {
			ids = append(ids, l.CVE)
		}
		var open []independentCase
		latest := ""
		var latestDate string
		for _, id := range spread(ids, perPackage) {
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
			c := independentCase{OS: system, Ecosystem: "rpm", Package: pkg, CVE: id, Source: source}
			for _, r := range doc.Releases {
				evr, ok := strings.CutPrefix(r.Package, pkg+"-")
				if !ok || !rhelCPE.MatchString(r.CPE) || evr == "" || evr[0] < '0' || evr[0] > '9' {
					continue
				}
				version, _, _ := strings.Cut(evr, "-")
				c.Area, c.Basis = "rhel9 fixed", "fixed in "+r.Package
				out = append(out, fixedAt(c, evr, version+"-0.el9")...)
				if r.Date > latestDate {
					latest, latestDate = evr, r.Date
				}
				break
			}
			for _, s := range doc.States {
				if s.Name != pkg || !rhelCPE.MatchString(s.CPE) {
					continue
				}
				c.Area, c.Basis = "rhel9 unfixed", "fix_state "+s.State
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
		// A state names no version, so these cases install the newest fixed build the
		// sample saw.
		if latest == "" {
			continue
		}
		for _, c := range open {
			c.Version = latest
			out = append(out, c)
		}
	}
	return out, nil
}

func collectUbuntu() ([]independentCase, error) {
	system := inventory.OS{Family: "linux", ID: "ubuntu", Version: "24.04", Codename: "noble", Arch: "amd64"}
	var out []independentCase
	for _, pkg := range samplePackages {
		source := "https://ubuntu.com/security/cves.json?order=descending&sort_by=published&limit=20&offset=20&package=" + url.QueryEscape(pkg)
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
		if err := get(source, &doc); err != nil {
			return nil, err
		}
		source = "https://ubuntu.com/security/"
		var open []independentCase
		latest, newest := "", ""
		picked := map[string]bool{}
		var ids []string
		for _, c := range doc.CVEs {
			ids = append(ids, c.ID)
		}
		for _, id := range spread(ids, perPackage) {
			picked[id] = true
		}
		for _, cve := range doc.CVEs {
			for _, p := range cve.Packages {
				for _, s := range p.Statuses {
					if p.Name != pkg || s.Release != "noble" {
						continue
					}
					c := independentCase{OS: system, Ecosystem: "deb", Package: pkg, CVE: cve.ID,
						Basis: strings.TrimSpace(s.Status + " " + s.Description), Source: source + cve.ID}
					version := strings.TrimSpace(s.Description)
					if s.Status == "released" && version != "" && !strings.Contains(version, " ") {
						if cve.ID > newest {
							latest, newest = version, cve.ID
						}
						if picked[cve.ID] {
							c.Area = "ubuntu24.04 fixed"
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
						c.Area = "ubuntu24.04 unfixed"
						open = append(open, c)
					}
				}
			}
		}
		if latest == "" {
			continue
		}
		for _, c := range open {
			c.Version = latest
			out = append(out, c)
		}
	}
	return out, nil
}

func collectDebian(trackerPath string) ([]independentCase, error) {
	f, err := os.Open(trackerPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var tracker map[string]map[string]struct {
		Releases map[string]struct {
			Status       string            `json:"status"`
			Fixed        string            `json:"fixed_version"`
			Urgency      string            `json:"urgency"`
			Repositories map[string]string `json:"repositories"`
		} `json:"releases"`
	}
	if err := json.NewDecoder(f).Decode(&tracker); err != nil {
		return nil, err
	}
	releases := []inventory.OS{
		{Family: "linux", ID: "debian", Version: "13", Codename: "trixie", Arch: "amd64"},
		{Family: "linux", ID: "debian", Version: "12", Codename: "bookworm", Arch: "amd64"},
	}
	// The tracker names source packages.
	rename := map[string]string{"sqlite": "sqlite3", "git": "git", "bind": "bind9"}
	var out []independentCase
	for _, system := range releases {
		for _, sample := range samplePackages {
			pkg := cmp.Or(rename[sample], sample)
			var ids []string
			for _, id := range slices.Sorted(maps.Keys(tracker[pkg])) {
				if strings.HasPrefix(id, "CVE-2025-") || strings.HasPrefix(id, "CVE-2026-") {
					if _, ok := tracker[pkg][id].Releases[system.Codename]; ok {
						ids = append(ids, id)
					}
				}
			}
			for _, id := range spread(ids, perPackage) {
				r := tracker[pkg][id].Releases[system.Codename]
				current := cmp.Or(r.Repositories[system.Codename+"-security"], r.Repositories[system.Codename])
				c := independentCase{OS: system, Ecosystem: "deb", Package: pkg, CVE: id, Version: current,
					Basis: strings.TrimSpace(r.Status + " " + r.Fixed), Source: "https://security-tracker.debian.org/tracker/" + id}
				switch {
				case r.Status == "resolved" && r.Fixed == "0":
					c.Area, c.Want = "debian unfixed", fixed
				case r.Status == "resolved" && r.Fixed != "":
					c.Area = "debian fixed"
					out = append(out, fixedAt(c, r.Fixed, r.Fixed+"~")...)
					continue
				case r.Status == "open":
					c.Area, c.Want = "debian unfixed", vulnerable
				case r.Status == "undetermined":
					c.Area, c.Want = "debian unfixed", unknown
				default:
					continue
				}
				out = append(out, c)
			}
		}
	}
	return out, nil
}

// collect writes the independent cases.
// The Debian cases are not written: the tracker states no data license, so they are
// derived from a local copy each time they are measured.
func collect(path string) error {
	var all []independentCase
	for _, source := range []func() ([]independentCase, error){collectRHEL, collectUbuntu} {
		cases, err := source()
		if err != nil {
			return err
		}
		all = append(all, cases...)
	}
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
