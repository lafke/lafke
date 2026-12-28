package matcher

import (
	"cmp"
	"regexp"
	"strings"
)

// pep440 is the version scheme of Python and its packages (PEP 440).
var pep440 = regexp.MustCompile(`^v?(?:(\d+)!)?(\d+(?:\.\d+)*)` +
	`(?:[-_.]?(alpha|beta|preview|pre|rc|a|b|c)[-_.]?(\d*))?` +
	`(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?` +
	`(?:[-_.]?(dev)[-_.]?(\d*))?` +
	`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)

var pepPhase = map[string]int{"a": 1, "alpha": 1, "b": 2, "beta": 2, "c": 3, "rc": 3, "pre": 3, "preview": 3}

func comparePEP440(a, b string) (int, bool) {
	x := pep440.FindStringSubmatch(strings.ToLower(strings.TrimSpace(a)))
	y := pep440.FindStringSubmatch(strings.ToLower(strings.TrimSpace(b)))
	if x == nil || y == nil {
		return 0, false
	}
	if c := compareNumbers(x[1], y[1]); c != 0 {
		return c, true
	}
	p, q := strings.Split(x[2], "."), strings.Split(y[2], ".")
	for i := range max(len(p), len(q)) {
		n, m := "0", "0"
		if i < len(p) {
			n = p[i]
		}
		if i < len(q) {
			m = q[i]
		}
		if c := compareNumbers(n, m); c != 0 {
			return c, true
		}
	}
	// A development release with no other segment precedes every pre-release of the
	// same version; a final release follows them.
	pre := func(m []string) int {
		switch {
		case m[3] != "":
			return pepPhase[m[3]]
		case m[5] == "" && m[6] == "" && m[8] != "":
			return 0
		}
		return 4
	}
	post := func(m []string) (int, string) {
		if m[5] != "" || m[6] != "" {
			return 1, m[5] + m[7]
		}
		return 0, ""
	}
	dev := func(m []string) (int, string) {
		if m[8] != "" {
			return 0, m[9]
		}
		return 1, ""
	}
	xp, xn := post(x)
	yp, yn := post(y)
	xd, xdn := dev(x)
	yd, ydn := dev(y)
	return cmp.Or(
		cmp.Compare(pre(x), pre(y)), compareNumbers(x[4], y[4]),
		cmp.Compare(xp, yp), compareNumbers(xn, yn),
		cmp.Compare(xd, yd), compareNumbers(xdn, ydn),
		strings.Compare(x[10], y[10]),
	), true
}

// openSSLVersion covers the letter releases of OpenSSL 1.x, such as 1.1.1za.
var openSSLVersion = regexp.MustCompile(`^(\d+\.\d+\.\d+)([a-z]{0,2})(?:-(alpha|beta|pre)\.?(\d*))?$`)

func compareOpenSSL(a, b string) (int, bool) {
	x, y := openSSLVersion.FindStringSubmatch(a), openSSLVersion.FindStringSubmatch(b)
	if x == nil || y == nil {
		return compareSemver(a, b)
	}
	c, ok := compareSemver(x[1], y[1])
	if !ok {
		return 0, false
	}
	phase := func(m []string) int {
		if m[3] == "" {
			return 1
		}
		return 0
	}
	// Letters count up: none, a..z, za..zz.
	return cmp.Or(c, cmp.Compare(phase(x), phase(y)), strings.Compare(x[3], y[3]), compareNumbers(x[4], y[4]),
		cmp.Compare(len(x[2]), len(y[2])), strings.Compare(x[2], y[2])), true
}
