package matcher

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// Version tokens of Maven: runs of digits or of other characters, an underscore among
// them. A hyphen or a change from one kind to the other starts a sub-version.
var versionToken = regexp.MustCompile(`\d+|[a-z_]+|[.\-]`)

type token struct {
	number bool
	text   string
	// sub marks a token introduced by a hyphen or a digit/letter transition.
	sub bool
}

func tokens(v string) ([]token, bool) {
	v = strings.ToLower(v)
	var out []token
	n, sub := 0, false
	for _, t := range versionToken.FindAllString(v, -1) {
		n += len(t)
		switch t {
		case ".":
			sub = false
		case "-":
			sub = true
		default:
			number := isDigit(t[0])
			if len(out) > 0 && out[len(out)-1].number != number {
				sub = true
			}
			out = append(out, token{number, t, sub})
			sub = false
		}
	}
	return out, n == len(v) && len(out) > 0 && out[0].number
}

// releaseRank is where a version without a qualifier stands among the qualifiers.
const releaseRank = 6

// mavenQualifier orders the well-known qualifiers around the release itself.
func mavenQualifier(t token, followedByNumber bool) int {
	s := t.text
	if followedByNumber {
		switch s {
		case "a":
			s = "alpha"
		case "b":
			s = "beta"
		case "m":
			s = "milestone"
		}
	}
	if rank, ok := map[string]int{"alpha": 1, "beta": 2, "milestone": 3, "rc": 4, "cr": 4, "snapshot": 5,
		"ga": releaseRank, "final": releaseRank, "release": releaseRank, "sp": 7}[s]; ok {
		return rank
	}
	return 8
}

// compareMaven follows the ordering of Maven's ComparableVersion for the forms
// published artifacts use.
func compareMaven(a, b string) (int, bool) {
	x, okx := tokens(a)
	y, oky := tokens(b)
	if !okx || !oky {
		return 0, false
	}
	// Trailing zeros and release words are insignificant, in each sub-version.
	trim := func(in []token) []token {
		var out []token
		null := func(t token) bool {
			return t.number && compareNumbers(t.text, "0") == 0 || !t.number && mavenQualifier(t, false) == releaseRank
		}
		for i := len(in) - 1; i >= 0; i-- {
			if null(in[i]) && (len(out) == 0 || out[0].sub) {
				continue
			}
			out = append([]token{in[i]}, out...)
		}
		return out
	}
	x, y = trim(x), trim(y)
	// rank places a token in Maven's order: qualifier < hyphen number < dot number.
	rank := func(list []token, i int) int {
		if i >= len(list) {
			return -1
		}
		switch {
		case !list[i].number:
			return 0
		case list[i].sub:
			return 1
		}
		return 2
	}
	qualifier := func(list []token, i int) int {
		return mavenQualifier(list[i], i+1 < len(list) && list[i+1].number)
	}
	for i := range max(len(x), len(y)) {
		rx, ry := rank(x, i), rank(y, i)
		var c int
		switch {
		case rx == -1 && ry == 0:
			c = cmp.Compare(releaseRank, qualifier(y, i))
		case ry == -1 && rx == 0:
			c = cmp.Compare(qualifier(x, i), releaseRank)
		case rx != ry:
			c = cmp.Compare(rx, ry)
		case rx == 0:
			p, q := qualifier(x, i), qualifier(y, i)
			c = cmp.Compare(p, q)
			if c == 0 && p == 8 {
				c = strings.Compare(x[i].text, y[i].text)
			}
		default:
			c = compareNumbers(x[i].text, y[i].text)
		}
		if c != 0 {
			return c, true
		}
	}
	return 0, true
}

var (
	gemVersion = regexp.MustCompile(`^[0-9]+(\.[0-9a-zA-Z]+)*(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	gemSegment = regexp.MustCompile(`[0-9]+|[a-zA-Z]+`)
)

// gemSegments is Gem::Version's canonical form: a hyphen reads as ".pre.", and the
// zeros that end the release and the pre-release are dropped.
func gemSegments(v string) ([]string, bool) {
	v = strings.TrimSpace(v)
	if !gemVersion.MatchString(v) {
		return nil, false
	}
	all := gemSegment.FindAllString(strings.ReplaceAll(v, "-", ".pre."), -1)
	word := slices.IndexFunc(all, func(s string) bool { return !isDigit(s[0]) })
	if word < 0 {
		word = len(all)
	}
	trim := func(s []string) []string {
		for len(s) > 0 && isDigit(s[len(s)-1][0]) && compareNumbers(s[len(s)-1], "0") == 0 {
			s = s[:len(s)-1]
		}
		return s
	}
	return slices.Concat(trim(all[:word]), trim(all[word:])), true
}

// compareGem follows Gem::Version: letters mark a pre-release and sort before numbers.
func compareGem(a, b string) (int, bool) {
	x, okx := gemSegments(a)
	y, oky := gemSegments(b)
	if !okx || !oky {
		return 0, false
	}
	for i := range max(len(x), len(y)) {
		p, q := "0", "0"
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		var c int
		switch pn, qn := isDigit(p[0]), isDigit(q[0]); {
		case pn && qn:
			c = compareNumbers(p, q)
		case pn:
			c = 1
		case qn:
			c = -1
		default:
			c = strings.Compare(p, q)
		}
		if c != 0 {
			return c, true
		}
	}
	return 0, true
}
