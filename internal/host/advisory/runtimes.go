package advisory

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	nodeURL      = "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json"
	osvQueryURL  = "https://api.osv.dev/v1/query"
	dotnetURL    = "https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json"
	dotnetPrefix = "https://builds.dotnet.microsoft.com/"
)

// toolPackages are the developer tools whose advisories OSV publishes as packages. The
// list is fixed, so a query says nothing about what is installed.
var toolPackages = []struct{ ecosystem, name string }{
	{"npm", "npm"}, {"npm", "pnpm"}, {"npm", "yarn"}, {"npm", "@yarnpkg/cli"}, {"npm", "bun"},
	{"crates.io", "deno"},
}

// records turns the OSV ranges of the named packages into records.
func (r osvRecord) records(keep func(ecosystem, name string) bool) []Record {
	if r.Withdrawn != "" {
		return nil
	}
	id, aliases := r.ID, []string{}
	for _, a := range r.Aliases {
		if strings.HasPrefix(a, "CVE-") && !strings.HasPrefix(id, "CVE-") {
			aliases = append(aliases, id)
			id = a
		} else {
			aliases = append(aliases, a)
		}
	}
	score, vector := r.cvss()
	var out []Record
	for _, a := range r.Affected {
		if !keep(a.Package.Ecosystem, a.Package.Name) {
			continue
		}
		sev := severityName(r.DatabaseSpecific.Severity)
		base := Record{Package: a.Package.Name, ID: id, Aliases: aliases, Severity: sev, CVSS: score, Vector: vector}
		ranged := intervals(base, a.Ranges)
		// The Go database leaves a module range open when the fix is a version the
		// module system does not know, and states it apart.
		if !slices.ContainsFunc(ranged, hasEnd) {
			if custom := intervals(base, a.EcosystemSpecific.CustomRanges); slices.ContainsFunc(custom, hasEnd) && !slices.ContainsFunc(custom, unreadableSemver) {
				// Nothing before the first version the module range names is affected.
				if len(custom) == 1 && custom[0].Introduced == "" && len(ranged) == 1 {
					custom[0].Introduced = ranged[0].Introduced
				}
				ranged = custom
			}
		}
		out = append(out, ranged...)
	}
	return out
}

func (f *Fetcher) golang(ctx context.Context, d *Dataset) error {
	d.URL = osvBucket + "Go/all.zip"
	return zipped(ctx, f, d.URL, func(name string) bool { return strings.HasPrefix(name, "GO-") }, parseOSV, func(r osvRecord) error {
		for _, rec := range r.records(func(_, name string) bool { return name == "stdlib" || name == "toolchain" }) {
			d.add(rec)
		}
		return nil
	})
}

func (f *Fetcher) npmTools(ctx context.Context, d *Dataset) error {
	d.URL = osvQueryURL
	for _, pkg := range toolPackages {
		token := ""
		for range 20 {
			query := map[string]any{"package": map[string]string{"ecosystem": pkg.ecosystem, "name": pkg.name}}
			if token != "" {
				query["page_token"] = token
			}
			body, err := json.Marshal(query)
			if err != nil {
				return err
			}
			file, err := f.download(ctx, http.MethodPost, osvQueryURL, body)
			if err != nil {
				return err
			}
			var page struct {
				Vulns []osvRecord `json:"vulns"`
				Next  string      `json:"next_page_token"`
			}
			err = json.NewDecoder(file).Decode(&page)
			f.release(file)
			if err != nil {
				return fmt.Errorf("%s: %w", osvQueryURL, err)
			}
			for _, r := range page.Vulns {
				for _, rec := range r.records(func(eco, name string) bool { return eco == pkg.ecosystem && name == pkg.name }) {
					d.add(rec)
				}
			}
			if token = page.Next; token == "" {
				break
			}
		}
		if token != "" {
			return fmt.Errorf("%s: too many pages for %s", osvQueryURL, pkg.name)
		}
	}
	return nil
}

func (f *Fetcher) nodejs(ctx context.Context, d *Dataset) error {
	d.URL = nodeURL
	var doc map[string]struct {
		CVE        []string `json:"cve"`
		Vulnerable string   `json:"vulnerable"`
		Patched    string   `json:"patched"`
		Severity   string   `json:"severity"`
		Ref        string   `json:"ref"`
	}
	if err := f.json(ctx, nodeURL, &doc); err != nil {
		return err
	}
	skipped := 0
	for key, v := range doc {
		spans, ok := parseSpans(v.Vulnerable)
		if !ok {
			skipped++
			continue
		}
		patched := patchedVersions(v.Patched)
		ids := v.CVE
		if len(ids) == 0 {
			ids = []string{"NODE-SECURITY-" + key}
		}
		for _, id := range ids {
			for _, s := range spans {
				rec := Record{Package: "node", ID: id, Severity: severityName(v.Severity), Introduced: s.lo.String(), Status: Open}
				for _, p := range patched {
					if !p.less(s.lo) && p.less(s.hi) && (rec.Fixed == "" || p.less(mustVersion(rec.Fixed))) {
						rec.Fixed, rec.Status = p.String(), Fixed
					}
				}
				if rec.Fixed == "" {
					rec.LastAffected = s.last()
				}
				d.Records = append(d.Records, rec)
			}
		}
	}
	if skipped > 0 {
		d.Window = fmt.Sprintf("%d Node.js advisories use a version range lafke does not read", skipped)
	}
	return nil
}

func hasEnd(r Record) bool { return r.Fixed != "" || r.LastAffected != "" }

var semverBound = regexp.MustCompile(`^v?\d+(\.\d+)*(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

func unreadableSemver(r Record) bool {
	for _, v := range []string{r.Introduced, r.Fixed, r.LastAffected} {
		if v != "" && !semverBound.MatchString(v) {
			return true
		}
	}
	return false
}

// intervals reads the version ranges of one affected package.
func intervals(base Record, ranges []osvRange) []Record {
	var out []Record
	for _, rg := range ranges {
		if rg.Type != "SEMVER" && rg.Type != "ECOSYSTEM" {
			continue
		}
		introduced, open := "", false
		for _, e := range rg.Events {
			rec := base
			switch {
			case e.Introduced != "":
				introduced, open = e.Introduced, true
				if introduced == "0" {
					introduced = ""
				}
				continue
			case e.Fixed != "":
				rec.Introduced, rec.Fixed, rec.Status = introduced, e.Fixed, Fixed
			case e.LastAffected != "":
				rec.Introduced, rec.LastAffected, rec.Status = introduced, e.LastAffected, Open
			default:
				continue
			}
			open = false
			out = append(out, rec)
		}
		if open {
			rec := base
			rec.Introduced, rec.Status = introduced, Open
			out = append(out, rec)
		}
	}
	return out
}

type triple [3]int

func (t triple) String() string     { return fmt.Sprintf("%d.%d.%d", t[0], t[1], t[2]) }
func (t triple) less(o triple) bool { return slices.Compare(t[:], o[:]) < 0 }

// span is the half-open version range [lo, hi).
type span struct{ lo, hi triple }

// last is the greatest version below hi, for a range that has no fix.
func (s span) last() string {
	h := s.hi
	for i := 2; i >= 0; i-- {
		if h[i] > 0 {
			h[i]--
			for j := i + 1; j < 3; j++ {
				h[j] = 999999
			}
			break
		}
	}
	return h.String()
}

var versionPart = regexp.MustCompile(`^(\d+)(?:\.(\d+|x))?(?:\.(\d+|x))?$`)

// parsePart reads "22.x", "1.2.x", "8" or "1.2.3", returning the version and how many
// leading numbers it fixes.
func parsePart(s string) (v triple, n int, ok bool) {
	m := versionPart.FindStringSubmatch(s)
	if m == nil {
		return v, 0, false
	}
	for i, g := range m[1:] {
		if g == "" || g == "x" {
			break
		}
		x, err := strconv.Atoi(g)
		if err != nil {
			return v, 0, false
		}
		v[i], n = x, i+1
	}
	return v, n, true
}

func mustVersion(s string) triple {
	v, _, _ := parsePart(s)
	return v
}

func next(v triple, n int) triple {
	v[n-1]++
	for i := n; i < 3; i++ {
		v[i] = 0
	}
	return v
}

var operator = regexp.MustCompile(`(<=|>=|<|\^|~)\s+`)

// parseSpans reads the forms the Node.js index uses. Anything else is rejected rather
// than guessed.
func parseSpans(expr string) ([]span, bool) {
	var out []span
	for _, alt := range strings.Split(expr, "||") {
		s := span{hi: triple{1 << 30}}
		fields := strings.Fields(operator.ReplaceAllString(alt, "$1"))
		if len(fields) == 0 {
			return nil, false
		}
		for _, field := range fields {
			op := ""
			for _, o := range []string{"<=", ">=", "<", "^"} {
				if rest, found := strings.CutPrefix(field, o); found {
					op, field = o, rest
					break
				}
			}
			v, n, ok := parsePart(field)
			if !ok {
				return nil, false
			}
			switch op {
			case "":
				s.lo, s.hi = v, next(v, n)
			case "^":
				s.lo, s.hi = v, next(v, 1)
			case ">=":
				s.lo = v
			case "<":
				s.hi = v
			case "<=":
				s.hi = next(v, n)
			}
		}
		out = append(out, s)
	}
	return out, true
}

func patchedVersions(expr string) []triple {
	var out []triple
	for _, alt := range strings.Split(expr, "||") {
		alt = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(alt), "^~>= "))
		if v, n, ok := parsePart(alt); ok && n == 3 {
			out = append(out, v)
		}
	}
	return out
}

// dotnet reads Microsoft's release metadata, which names the CVEs each runtime release
// fixes but not which part of .NET each one is in.
func (f *Fetcher) dotnet(ctx context.Context, d *Dataset) error {
	d.URL = dotnetURL
	d.Window = "covers .NET 6 and later runtimes; SDK-only vulnerabilities are not matched"
	var index struct {
		Channels []struct {
			Version  string `json:"channel-version"`
			EOL      string `json:"eol-date"`
			Releases string `json:"releases.json"`
		} `json:"releases-index"`
	}
	if err := f.json(ctx, dotnetURL, &index); err != nil {
		return err
	}
	d.Cycles = map[string][]Cycle{}
	for _, ch := range index.Channels {
		major, _, _ := strings.Cut(ch.Version, ".")
		if n, err := strconv.Atoi(major); err != nil || n < 6 {
			continue
		}
		if !strings.HasPrefix(ch.Releases, dotnetPrefix) {
			return fmt.Errorf("unexpected release feed %q", ch.Releases)
		}
		d.Cycles["dotnet"] = append(d.Cycles["dotnet"], Cycle{Cycle: ch.Version, EOL: ch.EOL})
		type part struct {
			Version string `json:"version"`
		}
		var doc struct {
			Releases []struct {
				Security bool `json:"security"`
				CVEs     []struct {
					ID string `json:"cve-id"`
				} `json:"cve-list"`
				Runtime *part `json:"runtime"`
				ASPNet  *part `json:"aspnetcore-runtime"`
			} `json:"releases"`
		}
		if err := f.reading(ctx, ch.Releases, func(r io.Reader) error { return json.NewDecoder(r).Decode(&doc) }); err != nil {
			return err
		}
		for _, rel := range doc.Releases {
			for name, p := range map[string]*part{"dotnet-runtime": rel.Runtime, "aspnetcore-runtime": rel.ASPNet} {
				if !rel.Security || p == nil || p.Version == "" {
					continue
				}
				for _, cve := range rel.CVEs {
					d.Records = append(d.Records, Record{Package: name, ID: cve.ID, Introduced: ch.Version + ".0-0", Fixed: p.Version, Status: Fixed,
						Note: "Microsoft lists this CVE for the .NET release; it may affect only part of .NET"})
				}
			}
		}
	}
	return nil
}
