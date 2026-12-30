package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// release writes the archives and their checksums.txt, as gh release download would.
func release(t *testing.T) (string, map[string]string) {
	t.Helper()
	dir := t.TempDir()
	sums := map[string]string{}
	var list strings.Builder
	for arch, name := range archives {
		data := []byte(arch)
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
		sums[arch] = fmt.Sprintf("%x", sha256.Sum256(data))
		fmt.Fprintf(&list, "%s  %s\n", sums[arch], name)
	}
	if err := os.WriteFile(filepath.Join(dir, "checksums.txt"), []byte(list.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, sums
}

func manifest(version string, sums map[string]string) string {
	text := "PackageIdentifier: Lafke.Lafke\nPackageVersion: " + version + `
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
- RelativeFilePath: lafke.exe
Installers:
`
	for _, arch := range []string{"x64", "arm64"} {
		text += fmt.Sprintf("- Architecture: %s\n  InstallerUrl: https://github.com/lafke/lafke/releases/download/v%s/%s\n  InstallerSha256: %s\n",
			arch, version, archives[arch], strings.ToUpper(sums[arch]))
	}
	return text
}

func TestTag(t *testing.T) {
	called := func([]string, string, ...string) ([]byte, error) {
		t.Fatal("command run for a rejected tag")
		return nil, nil
	}
	for _, tag := range []string{"1.2.3", "v1.2", "v1.2.3-rc.1", "v1.2.3+build", "v01.2.3", "v1.2.3\n", "--help"} {
		if err := run(called, []string{"verify", tag, "dir"}); err == nil {
			t.Errorf("%q accepted", tag)
		}
	}
}

func TestVerify(t *testing.T) {
	dir, _ := release(t)
	for _, test := range []struct {
		name, view  string
		attestation error
		ok          bool
	}{
		{"stable", `{"tagName":"v1.2.3"}`, nil, true},
		{"draft", `{"tagName":"v1.2.3","isDraft":true}`, nil, false},
		{"prerelease", `{"tagName":"v1.2.3","isPrerelease":true}`, nil, false},
		{"unattested", `{"tagName":"v1.2.3"}`, errors.New("no attestation"), false},
	} {
		var attested []string
		err := verify(func(_ []string, _ string, args ...string) ([]byte, error) {
			if args[0] == "attestation" {
				attested = append(attested, filepath.Base(args[2]))
				return nil, test.attestation
			}
			return []byte(test.view), nil
		}, "v1.2.3", dir)
		if (err == nil) != test.ok {
			t.Errorf("%s: %v", test.name, err)
		}
		if test.ok && len(attested) != 3 {
			t.Errorf("attested %v", attested)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, archives["arm64"]), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := checksums(dir); err == nil {
		t.Error("changed archive accepted")
	}
}

func TestSubmit(t *testing.T) {
	dir, sums := release(t)
	pr := func(title, state string) string {
		return fmt.Sprintf(`[{"title":%q,"state":%q,"url":"u"}]`, title, state)
	}
	missing := errors.New("gh: Not Found (HTTP 404)")
	for _, test := range []struct {
		name, prs, versions string
		apiErr              error
		token, manifest     string
		calls               string
		ok                  bool
	}{
		{"new", "[]", "1.0.0", nil, "secret", manifest("1.2.3", sums), "update submit", true},
		{"open", pr("New version: Lafke.Lafke version 1.2.3", "OPEN"), "", nil, "secret", "", "", true},
		{"merged", pr("New version: Lafke.Lafke version 1.2.3", "MERGED"), "", nil, "secret", "", "", true},
		{"closed", pr("New version: Lafke.Lafke version 1.2.3", "CLOSED"), "1.0.0", nil, "secret", manifest("1.2.3", sums), "update submit", true},
		{"other version", pr("New version: Lafke.Lafke version 1.2.30", "OPEN"), "1.0.0", nil, "secret", manifest("1.2.3", sums), "update submit", true},
		{"published", "[]", "1.0.0\n1.2.3", nil, "secret", "", "", true},
		{"no package", "[]", "", missing, "secret", "", "", false},
		{"api failure", "[]", "", errors.New("HTTP 502"), "secret", "", "", false},
		{"no token", "[]", "1.0.0", nil, "", "", "", false},
		{"other bytes", "[]", "1.0.0", nil, "secret", manifest("1.2.3", map[string]string{"x64": "0", "arm64": "0"}), "update", false},
	} {
		var calls []string
		err := submit(func(env []string, name string, args ...string) ([]byte, error) {
			switch {
			case name == "gh" && args[0] == "pr":
				return []byte(test.prs), nil
			case name == "gh":
				return []byte(test.versions), test.apiErr
			}
			calls = append(calls, args[0])
			if !slices.Contains(env, "GITHUB_TOKEN=secret") {
				t.Errorf("%s: komac has no token", test.name)
			}
			if slices.Contains(args, "--replace") {
				t.Errorf("%s: komac replaces a version", test.name)
			}
			if args[0] != "update" {
				return nil, nil
			}
			out := filepath.Join(args[slices.Index(args, "--output")+1], filepath.FromSlash(manifestRoot), "1.2.3")
			if err := os.MkdirAll(out, 0o700); err != nil {
				return nil, err
			}
			return nil, os.WriteFile(filepath.Join(out, packageID+".installer.yaml"), []byte(test.manifest), 0o600)
		}, "v1.2.3", dir, "komac", test.token)
		if (err == nil) != test.ok {
			t.Errorf("%s: %v", test.name, err)
		}
		if got := strings.Join(calls, " "); got != test.calls {
			t.Errorf("%s: komac ran %q, want %q", test.name, got, test.calls)
		}
	}
}

func TestCheckManifest(t *testing.T) {
	_, sums := release(t)
	urls := map[string]string{}
	for arch, name := range archives {
		urls[arch] = "https://github.com/lafke/lafke/releases/download/v1.2.3/" + name
	}
	good := manifest("1.2.3", sums)
	for name, change := range map[string][2]string{
		"version":      {"PackageVersion: 1.2.3", "PackageVersion: 1.2.4"},
		"architecture": {"Architecture: arm64", "Architecture: x64"},
		"url":          {"v1.2.3/lafke_windows_arm64", "v1.2.2/lafke_windows_arm64"},
		"nested type":  {"NestedInstallerType: portable", "NestedInstallerType: exe"},
		"file":         {"RelativeFilePath: lafke.exe", "RelativeFilePath: other.exe"},
		"alias":        {"RelativeFilePath: lafke.exe", "RelativeFilePath: lafke.exe\n  PortableCommandAlias: other"},
		"good":         {"", ""},
	} {
		path := filepath.Join(t.TempDir(), "m.yaml")
		if err := os.WriteFile(path, []byte(strings.Replace(good, change[0], change[1], 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := checkManifest(path, "1.2.3", urls, sums); (err == nil) != (name == "good") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestKomacEnv(t *testing.T) {
	env := komacEnv([]string{"PATH=p", "GH_TOKEN=a", "GITHUB_TOKEN=b", "WINGET_TOKEN=c", "CI=false"}, "c")
	if got := strings.Join(env, " "); got != "PATH=p GITHUB_TOKEN=c CI=true" {
		t.Error(got)
	}
}
