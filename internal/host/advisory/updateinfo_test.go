package advisory

import (
	"strings"
	"testing"
)

const updateInfoSample = `<?xml version="1.0"?><updates>
<update type="security"><id>RLSA-2026:1</id><severity>Important</severity>
 <references><reference type="cve" id="CVE-2026-1"/><reference type="self" id="RLSA-2026:1"/></references>
 <pkglist><collection><package name="libtiff" epoch="0" version="4.4.0" release="18.el9"/><package name="cups-libs" epoch="1" version="2.3.3op2" release="39.el9" src="cups-2.3.3op2-39.el9.src.rpm"/><package name="perl-Sub" version="1.12" release="481.el9" src="perl-5.32.1-481.el9.src.rpm"/></collection></pkglist>
</update>
<update type="bugfix"><id>RLBA-2026:2</id><pkglist><collection><package name="bash" version="5" release="1"/></collection></pkglist></update>
</updates>`

func TestReadUpdateInfo(t *testing.T) {
	got, err := readUpdateInfo(strings.NewReader(updateInfoSample))
	if err != nil {
		t.Fatal(err)
	}
	// Only a binary versioned as its source stands for the source.
	if len(got) != 4 || got[0].Package != "libtiff" || got[0].Fixed != "4.4.0-18.el9" || got[1].Fixed != "1:2.3.3op2-39.el9" ||
		got[2].Package != SourceKey("cups") || got[2].Fixed != got[1].Fixed || got[3].Package != "perl-Sub" ||
		got[0].ID != "CVE-2026-1" || got[0].Severity != "high" || got[0].Status != Fixed {
		t.Fatalf("%+v", got)
	}
	for name, damaged := range map[string]string{"cut short": updateInfoSample[:300], "empty": "<updates></updates>"} {
		if _, err := readUpdateInfo(strings.NewReader(damaged)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
