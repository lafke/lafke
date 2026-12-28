package matcher_test

import (
	"testing"

	"github.com/lafke/lafke/internal/host/matcher"
)

func TestCompare(t *testing.T) {
	// Each row is ordered: a < b. The cases follow the ecosystems' own documentation
	// and test suites.
	less := map[string][][2]string{
		"deb": {
			{"1.0-1", "1.0-2"}, {"1.0~rc1-1", "1.0-1"}, {"1.0-1", "1.0-1+b1"}, {"1.0-1", "1:0.1-1"},
			{"3.0.11-1~deb12u2", "3.0.11-1"}, {"3.0.11-1~deb12u2", "3.0.11-1~deb12u10"}, {"1.0", "1.0a"}, {"1.0a", "1.0+"},
			{"2.36-9+deb12u9", "2.36-9+deb12u10"}, {"1:9.6p1-3ubuntu13", "1:9.6p1-3ubuntu13.3"},
			{"6.12.48-1", "6.12.57-1"}, {"1.0~~", "1.0~"}, {"9", "10"},
		},
		"rpm": {
			{"1.0-1.el9", "1.0-2.el9"}, {"1.0~rc1-1", "1.0-1"}, {"1.0-1", "1.0^git1-1"}, {"1.0", "1.0a"},
			{"3.2.2-6.el9", "1:1.0-1"}, {"3.2.2-6.el9", "3.2.2-6.el9_5.1"}, {"2.0.1a", "2.0.2"}, {"1.a", "1.1"},
		},
		"alpm": {
			{"1.0a", "1.0"}, {"1.0b", "1.0beta"}, {"1.0rc", "1.0"}, {"1.0", "1.0.a"}, {"1.0-1", "1.0-2"}, {"1.0.1-1", "1:0.1-1"},
		},
		"apk": {
			{"1.0-r0", "1.0-r1"}, {"1.0_rc1", "1.0"}, {"1.0_alpha2", "1.0_beta1"}, {"1.0", "1.0_p1"},
			{"1.0", "1.0.1"}, {"1.0a", "1.0b"}, {"3.3.2-r0", "3.3.2-r1"}, {"1.01", "1.1"}, {"1.2.9", "1.2.10"}, {"1.0_git20240101", "1.0_p1"},
			{"1.0~1234", "1.0~2345"}, {"1.0~1234-r1", "1.0~2345-r0"},
		},
		"nuget": {
			{"1.0.0-alpha", "1.0.0-BETA"}, {"1.0.0-BETA.2", "1.0.0-beta.11"}, {"1.0.0-RC.1", "1.0.0"},
		},
		"gem": {
			{"1.0.a", "1.0"}, {"2.1-1", "2.1"}, {"1.0.0-rc1", "1.0.0.rc1"}, {"1.0.0.RC1", "1.0.0.alpha"},
		},
		"maven": {
			{"1.0-rc-2", "1.0-SNAPSHOT"}, {"1.0-SNAPSHOT", "1.0"}, {"1.0", "1.0-sp1"}, {"1.0", "1_0"},
		},
		"tool": {
			{"1.2.3", "1.2.4"}, {"1.9.0", "1.10.0"}, {"2.0.0-rc.1", "2.0.0"}, {"1.27.0-0", "1.27.0-rc.1"}, {"1.27.0-rc.2", "1.27.0-rc.10"},
			{"1.27.0-rc.1", "1.27.0"}, {"8.0.0-preview.7", "8.0.0-rc.1"}, {"26.0", "26.0.1"}, {"10.0.26100.999", "10.0.26100.6899"},
		},
	}
	for eco, rows := range less {
		for _, r := range rows {
			for _, c := range []struct {
				a, b string
				want int
			}{{r[0], r[1], -1}, {r[1], r[0], 1}, {r[0], r[0], 0}} {
				got, ok := matcher.Compare(eco, c.a, c.b)
				if !ok || got != c.want {
					t.Errorf("%s: Compare(%q, %q) = %d, %v; want %d", eco, c.a, c.b, got, ok, c.want)
				}
			}
		}
	}
	for eco, bad := range map[string]string{"deb": "abc", "apk": "one", "tool": "1.x", "rpm": ""} {
		if _, ok := matcher.Compare(eco, bad, "1.0"); ok {
			t.Errorf("%s: %q must not be comparable", eco, bad)
		}
	}
}

func TestPEP440AndOpenSSLOrder(t *testing.T) {
	for eco, ascending := range map[string][]string{
		"pypi":    {"1.0.dev0", "1.0a1.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.0.1", "1!0.5"},
		"openssl": {"1.1.1", "1.1.1a", "1.1.1w", "1.1.1z", "1.1.1za", "1.1.1zb", "3.0.0-beta1", "3.0.0", "3.0.15"},
	} {
		for i := 1; i < len(ascending); i++ {
			if c, ok := matcher.Compare(eco, ascending[i-1], ascending[i]); !ok || c >= 0 {
				t.Errorf("%s: %s < %s: %d %v", eco, ascending[i-1], ascending[i], c, ok)
			}
			if c, ok := matcher.Compare(eco, ascending[i], ascending[i-1]); !ok || c <= 0 {
				t.Errorf("%s: %s > %s: %d %v", eco, ascending[i], ascending[i-1], c, ok)
			}
		}
	}
	if c, ok := matcher.Compare("pypi", "1.0", "1.0.0"); !ok || c != 0 {
		t.Error("trailing zeros are insignificant")
	}
}
