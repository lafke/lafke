package matcher_test

import (
	"testing"

	"github.com/lafke/lafke/internal/host/matcher"
)

// The cases follow the ordering examples of the Maven POM reference and RubyGems.
func TestMavenAndGemOrder(t *testing.T) {
	for eco, pairs := range map[string][][2]string{
		"maven": {
			{"1", "1.1"}, {"1-snapshot", "1"}, {"1", "1-sp"}, {"1-foo2", "1-foo10"}, {"1-alpha1", "1-beta1"},
			{"1-rc1", "1"}, {"1-m1", "1-rc1"}, {"1.0-sp", "1.0.1"}, {"2.9.10", "2.9.10.8"}, {"2.14.1", "2.15.0"},
			{"2.0-beta9", "2.0"}, {"4.1.0.Final", "4.1.1.Final"}, {"1-sp", "1-1"}, {"1-1", "1.1"}, {"31.1-android", "31.1-jre"},
		},
		"gem": {
			{"1.0.0.pre1", "1.0.0"}, {"1.0.0.alpha", "1.0.0.beta"}, {"1.9", "1.10"}, {"1.0", "1.0.1"},
			{"1.0.0.rc1", "1.0.0.rc2"}, {"6.1.7", "6.1.7.1"},
		},
	} {
		for _, p := range pairs {
			if c, ok := matcher.Compare(eco, p[0], p[1]); !ok || c >= 0 {
				t.Errorf("%s: %s < %s: %d %v", eco, p[0], p[1], c, ok)
			}
			if c, ok := matcher.Compare(eco, p[1], p[0]); !ok || c <= 0 {
				t.Errorf("%s: %s > %s: %d %v", eco, p[1], p[0], c, ok)
			}
		}
	}
	for _, p := range [][3]string{{"maven", "1", "1.0.0"}, {"maven", "1.0", "1.0-final"}, {"maven", "1-a1", "1-alpha-1"}, {"gem", "1", "1.0.0"}} {
		if c, ok := matcher.Compare(p[0], p[1], p[2]); !ok || c != 0 {
			t.Errorf("%s: %s == %s: %d %v", p[0], p[1], p[2], c, ok)
		}
	}
}
