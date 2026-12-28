package matcher

import (
	"cmp"
	"regexp"
	"strconv"
	"strings"
)

// Compare orders two versions by the rules of an ecosystem. ok is false when either is
// not a version of that kind, and then nothing may be concluded.
func Compare(ecosystem, a, b string) (order int, ok bool) {
	if a == "" || b == "" {
		return 0, false
	}
	switch ecosystem {
	case "deb":
		return compareDeb(a, b)
	case "rpm":
		return compareRPM(a, b, false)
	case "alpm":
		return compareRPM(a, b, true)
	case "apk":
		return compareAPK(a, b)
	case "maven":
		return compareMaven(a, b)
	case "gem":
		return compareGem(a, b)
	case "nuget":
		// NuGet ignores the case of a pre-release label.
		return compareSemver(strings.ToLower(a), strings.ToLower(b))
	case "pypi":
		return comparePEP440(a, b)
	case "openssl":
		return compareOpenSSL(a, b)
	}
	return compareSemver(a, b)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c|0x20) >= 'a' && (c|0x20) <= 'z' }

// compareNumbers compares digit strings of any length.
func compareNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

func leading(s string, in func(byte) bool) (string, string) {
	i := 0
	for i < len(s) && in(s[i]) {
		i++
	}
	return s[:i], s[i:]
}

// splitEpoch separates "1:2.3" into the epoch and the rest.
func splitEpoch(v string) (string, string, bool) {
	e, rest, found := strings.Cut(v, ":")
	if !found {
		return "0", v, true
	}
	if d, tail := leading(e, isDigit); d == "" || tail != "" {
		return "", "", false
	}
	return e, rest, true
}

// compareDeb is the algorithm of deb-version(7).
func compareDeb(a, b string) (int, bool) {
	ea, va, oka := splitEpoch(a)
	eb, vb, okb := splitEpoch(b)
	if !oka || !okb || va == "" || vb == "" || !isDigit(va[0]) || !isDigit(vb[0]) || strings.ContainsAny(va+vb, " \t") {
		return 0, false
	}
	if strings.HasSuffix(va, "-") || strings.HasSuffix(vb, "-") {
		return 0, false
	}
	if c := compareNumbers(ea, eb); c != 0 {
		return c, true
	}
	split := func(v string) (string, string) {
		if i := strings.LastIndexByte(v, '-'); i >= 0 {
			return v[:i], v[i+1:]
		}
		return v, ""
	}
	ua, ra := split(va)
	ub, rb := split(vb)
	return cmp.Or(debPart(ua, ub), debPart(ra, rb)), true
}

// weight orders a non-digit: ~ before the end of the string, then letters, then the rest.
func weight(s string) int {
	switch {
	case s == "" || isDigit(s[0]):
		return 0
	case s[0] == '~':
		return -1
	case isAlpha(s[0]):
		return int(s[0])
	}
	return int(s[0]) + 256
}

func debPart(a, b string) int {
	for a != "" || b != "" {
		for (a != "" && !isDigit(a[0])) || (b != "" && !isDigit(b[0])) {
			if c := cmp.Compare(weight(a), weight(b)); c != 0 {
				return c
			}
			a, b = a[1:], b[1:]
		}
		var x, y string
		x, a = leading(a, isDigit)
		y, b = leading(b, isDigit)
		if c := compareNumbers(x, y); c != 0 {
			return c
		}
	}
	return 0
}

// compareRPM orders epoch:version-release. pacman differs in one rule: a trailing
// alphabetic suffix is older than none (1.0a < 1.0).
func compareRPM(a, b string, pacman bool) (int, bool) {
	ea, va, oka := splitEpoch(a)
	eb, vb, okb := splitEpoch(b)
	if !oka || !okb || va == "" || vb == "" || strings.ContainsAny(va+vb, " \t") {
		return 0, false
	}
	if c := compareNumbers(ea, eb); c != 0 {
		return c, true
	}
	split := func(v string) (string, string) {
		if i := strings.LastIndexByte(v, '-'); i >= 0 {
			return v[:i], v[i+1:]
		}
		return v, ""
	}
	ua, ra := split(va)
	ub, rb := split(vb)
	c := rpmPart(ua, ub, pacman)
	if c == 0 && ra != "" && rb != "" {
		c = rpmPart(ra, rb, pacman)
	}
	return c, true
}

func rpmPart(a, b string, pacman bool) int {
	// pacman predates rpm's ~ and ^, and stops before skipping separators when one
	// side has run out, so "1.0" < "1.0.a" while "1.0a" < "1.0".
	separator := func(c byte) bool { return !isDigit(c) && !isAlpha(c) && (pacman || c != '~' && c != '^') }
	for a != "" || b != "" {
		if pacman && (a == "" || b == "") {
			break
		}
		_, a = leading(a, separator)
		_, b = leading(b, separator)
		at, bt := strings.HasPrefix(a, "~"), strings.HasPrefix(b, "~")
		if at || bt {
			if !at {
				return 1
			}
			if !bt {
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		ac, bc := strings.HasPrefix(a, "^"), strings.HasPrefix(b, "^")
		if ac || bc {
			switch {
			case a == "":
				return -1
			case b == "":
				return 1
			case !ac:
				return 1
			case !bc:
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if a == "" || b == "" {
			break
		}
		numeric := isDigit(a[0])
		class := isAlpha
		if numeric {
			class = isDigit
		}
		var x, y string
		x, a = leading(a, class)
		y, b = leading(b, class)
		if y == "" {
			// Different classes: a number is newer than letters.
			if numeric {
				return 1
			}
			return -1
		}
		var c int
		if numeric {
			c = compareNumbers(x, y)
		} else {
			c = strings.Compare(x, y)
		}
		if c != 0 {
			return c
		}
	}
	switch {
	case a == "" && b == "":
		return 0
	case a == "":
		if pacman && isAlpha(b[0]) {
			return 1
		}
		return -1
	default:
		if pacman && isAlpha(a[0]) {
			return -1
		}
		return 1
	}
}

var apkVersion = regexp.MustCompile(`^(\d+(?:\.\d+)*)([a-z])?((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)(?:~([0-9a-f]+))?(?:-r(\d+))?$`)

var apkSuffix = map[string]int{"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}

func compareAPK(a, b string) (int, bool) {
	x, y := apkVersion.FindStringSubmatch(a), apkVersion.FindStringSubmatch(b)
	if x == nil || y == nil {
		return 0, false
	}
	p, q := strings.Split(x[1], "."), strings.Split(y[1], ".")
	for i := 0; i < len(p) && i < len(q); i++ {
		var c int
		// A component after the first that starts with 0 is compared as a fraction.
		if i > 0 && (p[i][0] == '0' || q[i][0] == '0') {
			c = strings.Compare(strings.TrimRight(p[i], "0"), strings.TrimRight(q[i], "0"))
		} else {
			c = compareNumbers(p[i], q[i])
		}
		if c != 0 {
			return c, true
		}
	}
	if c := cmp.Or(cmp.Compare(len(p), len(q)), strings.Compare(x[2], y[2])); c != 0 {
		return c, true
	}
	s, t := strings.Split(x[3], "_")[1:], strings.Split(y[3], "_")[1:]
	for i := range max(len(s), len(t)) {
		rank := func(list []string) (int, string) {
			if i >= len(list) {
				return 0, ""
			}
			name := strings.TrimRight(list[i], "0123456789")
			return apkSuffix[name], list[i][len(name):]
		}
		ra, na := rank(s)
		rb, nb := rank(t)
		if c := cmp.Or(cmp.Compare(ra, rb), compareNumbers(na, nb)); c != 0 {
			return c, true
		}
	}
	// The commit hash a build names comes after its suffixes and before the revision.
	// No revision is older than -r0.
	revision := func(r string) int { return min(len(r), 1) }
	return cmp.Or(strings.Compare(x[4], y[4]), cmp.Compare(revision(x[5]), revision(y[5])), compareNumbers(x[5], y[5])), true
}

// unordered reports two versions that their ecosystem orders only by something that
// says nothing about which was built first: apk compares the commit hashes of builds
// of one release as text. Nothing about a fix follows from that.
func unordered(ecosystem, a, b string) bool {
	if ecosystem != "apk" {
		return false
	}
	x, y := apkVersion.FindStringSubmatch(a), apkVersion.FindStringSubmatch(b)
	return x != nil && y != nil && x[4] != "" && y[4] != "" && x[4] != y[4] && x[1] == y[1] && x[2] == y[2] && x[3] == y[3]
}

// compareSemver orders dotted numbers of any length with a semantic-versioning
// pre-release. Build metadata is ignored.
func compareSemver(a, b string) (int, bool) {
	parse := func(v string) ([]string, []string, bool) {
		v, _, _ = strings.Cut(strings.TrimPrefix(v, "v"), "+")
		core, pre, has := strings.Cut(v, "-")
		parts := strings.Split(core, ".")
		for _, p := range parts {
			if _, err := strconv.ParseUint(p, 10, 63); err != nil {
				return nil, nil, false
			}
		}
		if !has {
			return parts, nil, true
		}
		return parts, strings.Split(pre, "."), pre != ""
	}
	p, pp, oka := parse(a)
	q, qp, okb := parse(b)
	if !oka || !okb {
		return 0, false
	}
	for i := range max(len(p), len(q)) {
		x, y := "0", "0"
		if i < len(p) {
			x = p[i]
		}
		if i < len(q) {
			y = q[i]
		}
		if c := compareNumbers(x, y); c != 0 {
			return c, true
		}
	}
	switch {
	case pp == nil && qp == nil:
		return 0, true
	case pp == nil:
		return 1, true
	case qp == nil:
		return -1, true
	}
	for i := range min(len(pp), len(qp)) {
		x, y := pp[i], qp[i]
		dx, tx := leading(x, isDigit)
		dy, ty := leading(y, isDigit)
		nx, ny := dx != "" && tx == "", dy != "" && ty == ""
		var c int
		switch {
		case nx && ny:
			c = compareNumbers(x, y)
		case nx:
			c = -1
		case ny:
			c = 1
		default:
			c = strings.Compare(x, y)
		}
		if c != 0 {
			return c, true
		}
	}
	return cmp.Compare(len(pp), len(qp)), true
}
