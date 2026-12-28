package artifact_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lafke/lafke/internal/artifact"
	"github.com/lafke/lafke/internal/finding"
)

func zipOf(t testing.TB, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(f, files[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func tarGz(t testing.TB, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	w := tar.NewWriter(z)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		body := files[name]
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func examine(name string, body []byte, limits artifact.Limits) artifact.Result {
	s := artifact.NewScanner(context.Background(), limits)
	s.File(name, int64(len(body)), bytes.NewReader(body))
	return s.Finish()
}

func components(r artifact.Result) []string {
	var out []string
	for _, c := range r.Components {
		out = append(out, c.Ecosystem+" "+c.Name+" "+c.Version+" "+c.License)
	}
	slices.Sort(out)
	return out
}

func failed(r artifact.Result, text string) bool {
	return slices.ContainsFunc(r.Checks, func(c finding.Check) bool {
		return c.Status == finding.CheckFailed && strings.Contains(c.Detail, text)
	})
}

func TestPackageArchives(t *testing.T) {
	inner := zipOf(t, map[string]string{
		"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": "#comment\ngroupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n",
		"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.xml":        "<project><licenses><license><name>Apache-2.0</name></license></licenses></project>",
	})
	for name, tt := range map[string]struct {
		body []byte
		want []string
	}{
		"app.war": {zipOf(t, map[string]string{"WEB-INF/lib/log4j-core.jar": string(inner)}),
			[]string{"maven org.apache.logging.log4j:log4j-core 2.14.1 Apache-2.0"}},
		"plain.jar": {zipOf(t, map[string]string{"META-INF/MANIFEST.MF": "Implementation-Title: Very Long\r\n  Name\r\nImplementation-Version: 1.2\r\n\r\n"}),
			[]string{"jar Very Long Name 1.2 "}},
		"demo-1.0-py3-none-any.whl": {zipOf(t, map[string]string{"demo-1.0.dist-info/METADATA": "Name: demo\nVersion: 1.0\nLicense-Expression: MIT\n\nName: not this\n"}),
			[]string{"pypi demo 1.0 MIT"}},
		"demo-2.0.0.tgz": {tarGz(t, map[string]string{
			"package/package.json":                       `{"name":"demo","version":"2.0.0","license":"ISC","dependencies":{"left-pad":"^1"}}`,
			"package/node_modules/left-pad/package.json": `{"name":"left-pad","version":"1.3.0"}`,
			"package/test/fixtures/package.json":         `{"name":"not-installed","version":"0.0.1"}`,
		}), []string{"npm demo 2.0.0 ISC", "npm left-pad 1.3.0 "}},
		"demo.3.0.0.nupkg": {zipOf(t, map[string]string{
			"Demo.nuspec":                `<package><metadata><id>Demo</id><version>3.0.0</version><license type="expression">MIT</license></metadata></package>`,
			"content/templates/x.nuspec": `<package><metadata><id>Template</id><version>1.0.0</version></metadata></package>`,
		}), []string{"nuget Demo 3.0.0 MIT"}},
	} {
		got := examine(name, tt.body, artifact.DefaultLimits())
		if !slices.Equal(components(got), tt.want) {
			t.Errorf("%s: %q, want %q (%+v)", name, components(got), tt.want, got.Checks)
		}
		if len(got.Files) == 0 || len(got.Files[0].SHA256) != 64 {
			t.Errorf("%s: files %+v", name, got.Files)
		}
	}
}

// The test binary is a Go program with build information.
func TestGoBinary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		body []byte
	}{
		{"server", body},
		// Programs are found inside release archives under any name.
		{"release.tar.gz", tarGz(t, map[string]string{"bin/server": string(body)})},
		{"release.zip", zipOf(t, map[string]string{"bin/server": string(body)})},
	} {
		got := examine(tt.name, tt.body, artifact.DefaultLimits())
		if !slices.ContainsFunc(components(got), func(c string) bool { return strings.HasPrefix(c, "golang stdlib v1.") }) {
			t.Fatalf("%s: no standard library in %q (%+v)", tt.name, components(got), got.Checks)
		}
		binary := got.Files[slices.IndexFunc(got.Files, func(f finding.ArtifactFile) bool { return f.Arch != "" })]
		if !strings.HasPrefix(binary.Toolchain, "go1.") || binary.Protections["nx"] == "" {
			t.Errorf("%s: %+v", tt.name, binary)
		}
	}
}

func TestDamagedAndHostileInput(t *testing.T) {
	small := artifact.DefaultLimits()
	small.Files, small.Entry, small.Expanded, small.Depth = 20, 1<<20, 2<<20, 1
	metadata := "demo.dist-info/METADATA"
	deep := zipOf(t, map[string]string{"a.jar": string(zipOf(t, map[string]string{"b.jar": string(zipOf(t, map[string]string{"c.jar": "x"}))}))})
	many := map[string]string{}
	for i := range 40 {
		many[strings.Repeat("a", i+1)+".dist-info/METADATA"] = "Name: a\nVersion: 1\n"
	}
	whole := zipOf(t, map[string]string{metadata: "Name: a\nVersion: 1\n"})
	for _, tt := range []struct {
		name, file, reason string
		body               []byte
		limits             artifact.Limits
	}{
		{"truncated zip", "a.whl", "damaged", whole[:len(whole)/2], small},
		{"truncated tar", "a.tgz", "damaged", tarGz(t, map[string]string{"package/package.json": "{}"})[:30], small},
		{"not the archive it says", "a.jar", "not the archive", []byte("hello"), small},
		{"nesting", "a.war", "nested deeper", deep, small},
		{"file count", "a.whl", "too many files", zipOf(t, many), small},
		{"bomb", "a.whl", "bomb", zipOf(t, map[string]string{metadata: strings.Repeat("\x00", 101<<20)}), artifact.DefaultLimits()},
		{"expanded size", "a.whl", "size limit", zipOf(t, map[string]string{"big.so": strings.Repeat("\x7fELF", 1<<20)}), small},
		{"damaged elf", "a.so", "damaged", []byte("\x7fELF\x02\x01\x01 broken"), small},
		{"bad manifest", "a.tgz", "unreadable", tarGz(t, map[string]string{"package/package.json": "{"}), small},
	} {
		got := examine(tt.file, tt.body, tt.limits)
		if !failed(got, tt.reason) {
			t.Errorf("%s: no failed check about %q in %+v", tt.name, tt.reason, got.Checks)
		}
	}
}

func TestDirectoryIgnoresLinks(t *testing.T) {
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outside, "x.dist-info"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "x.dist-info", "METADATA"), []byte("Name: outside\nVersion: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	inside := t.TempDir()
	if err := os.Symlink(filepath.Join(outside, "x.dist-info"), filepath.Join(inside, "y.dist-info")); err != nil {
		t.Skip("no symbolic links:", err)
	}
	report, inv, err := artifact.Scan(context.Background(), inside, artifact.Options{Limits: artifact.DefaultLimits(), Load: noData})
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Components) != 0 || report.Scan.Status != finding.CheckFailed {
		t.Errorf("a link led outside, or an empty scan read as clean: %+v %+v", inv.Components, report.Scan)
	}
}

func FuzzFile(f *testing.F) {
	f.Add("a.whl", zipOf(f, map[string]string{"a.dist-info/METADATA": "Name: a\nVersion: 1\n"}))
	f.Add("a.tgz", tarGz(f, map[string]string{"package/package.json": `{"name":"a","version":"1"}`}))
	f.Add("a.jar", zipOf(f, map[string]string{"META-INF/MANIFEST.MF": "A: b\n"}))
	f.Add("a.so", []byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00>\x00"))
	f.Add("a.exe", []byte("MZ\x90\x00"))
	f.Add("a", []byte("\xcf\xfa\xed\xfe\x07\x00\x00\x01"))
	f.Add("x.deps.json", []byte(`{"libraries":{"a/1":{"type":"package"}}}`))
	limits := artifact.DefaultLimits()
	limits.Files, limits.Entry, limits.Expanded, limits.Depth, limits.Metadata = 200, 1<<20, 4<<20, 2, 1<<16
	f.Fuzz(func(t *testing.T, name string, body []byte) {
		examine(name, body, limits)
	})
}
