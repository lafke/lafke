package matcher_test

import (
	"bufio"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/lafke/lafke/internal/host/matcher"
)

// The vectors in testdata/versions were ordered by each ecosystem's own implementation:
// dpkg, apk-tools, rpm, npm's semver, golang.org/x/mod/semver, the semver crate,
// NuGet.Versioning, packaging, Gem::Version and Maven's ComparableVersion. See
// scripts/vercompare.
var vectors = map[string]struct {
	ecosystem string
	// lenient is a scheme lafke reads more forms of than its implementation: a release
	// with fewer or zero-padded numbers, ordered numerically. Tool versions, Windows
	// builds and vendor data are written so.
	lenient bool
}{
	"deb": {ecosystem: "deb"}, "apk": {ecosystem: "apk", lenient: true}, "rpm": {ecosystem: "rpm"},
	"npm": {"tool", true}, "golang": {"tool", true}, "cargo": {"tool", true}, "nuget": {"nuget", true},
	"pypi": {ecosystem: "pypi"}, "gem": {ecosystem: "gem"}, "maven": {ecosystem: "maven"},
}

// A version without a release names every release of it, as in an rpm dependency,
// while rpm.ver orders it before them.
func oneRelease(ecosystem, a, b string) bool {
	return ecosystem == "rpm" && strings.Contains(a, "-") != strings.Contains(b, "-")
}

func TestVersionVectors(t *testing.T) {
	for name, v := range vectors {
		file, err := os.Open("testdata/versions/" + name + ".tsv")
		if err != nil {
			t.Fatal(err)
		}
		var rows, decided, refused, failed int
		var versions []string
		sc := bufio.NewScanner(file)
		for sc.Scan() {
			x := strings.Split(sc.Text(), "\t")
			if len(x) != 3 {
				t.Fatalf("%s: %q", name, sc.Text())
			}
			rows++
			got, ok := matcher.Compare(v.ecosystem, x[0], x[1])
			switch {
			case x[2] == "invalid":
				if ok && !v.lenient {
					failed++
					t.Errorf("%s: %q %q is ordered %d, its implementation refuses it", name, x[0], x[1], got)
				}
			case !ok:
				// Refusing is safe: the component is reported as not evaluated.
				refused++
			case oneRelease(v.ecosystem, x[0], x[1]):
			case strconv.Itoa(got) != x[2]:
				failed++
				t.Errorf("%s: Compare(%q, %q) = %d, want %s", name, x[0], x[1], got, x[2])
			default:
				decided++
				versions = append(versions, x[0], x[1])
			}
			if failed > 5 {
				break
			}
		}
		file.Close()
		if failed == 0 && (rows < 1000 || refused > 20 || decided == 0) {
			t.Errorf("%s: %d rows, %d compared, %d refused", name, rows, decided, refused)
		}
		// Sorting by it must give an order: every earlier version at most every later.
		versions = versions[:min(len(versions), 300)]
		order := func(a, b string) int { c, _ := matcher.Compare(v.ecosystem, a, b); return c }
		if v.ecosystem != "rpm" {
			slices.SortFunc(versions, order)
			for i, a := range versions {
				for _, b := range versions[i+1:] {
					if order(a, b) > 0 || order(b, a) < 0 {
						t.Fatalf("%s: %q sorts before %q and compares after it", name, a, b)
					}
				}
			}
		}
	}
}
