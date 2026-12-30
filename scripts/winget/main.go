// Command winget submits the WinGet update for a published Lafke release.
//
//	winget verify <tag> <dir>          download and verify the Windows archives
//	winget submit <tag> <dir> <komac>  open the pull request with komac
//
// verify needs GH_TOKEN. submit also needs WINGET_TOKEN, which only komac receives.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	repo         = "lafke/lafke"
	upstream     = "microsoft/winget-pkgs"
	packageID    = "Lafke.Lafke"
	manifestRoot = "manifests/l/Lafke/Lafke"
)

// archives maps each WinGet architecture to its release asset.
var archives = map[string]string{
	"x64":   "lafke_windows_amd64.zip",
	"arm64": "lafke_windows_arm64.zip",
}

var stableTag = regexp.MustCompile(`^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$`)

// runner runs a command and returns its standard output. A nil env inherits ours.
type runner func(env []string, name string, args ...string) ([]byte, error)

func execute(env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = env
	var stderr strings.Builder
	cmd.Stderr = io.MultiWriter(os.Stderr, &stderr)
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("%s: %w: %s", filepath.Base(name), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func main() {
	if err := run(execute, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(r runner, args []string) error {
	usage := errors.New("usage: winget verify <tag> <dir> | winget submit <tag> <dir> <komac>")
	if len(args) < 3 {
		return usage
	}
	tag, dir := args[1], args[2]
	if !stableTag.MatchString(tag) {
		return fmt.Errorf("%q is not a stable release tag (vX.Y.Z)", tag)
	}
	switch {
	case args[0] == "verify" && len(args) == 3:
		return verify(r, tag, dir)
	case args[0] == "submit" && len(args) == 4:
		// Keep the token away from every command but komac.
		token := os.Getenv("WINGET_TOKEN")
		if err := os.Unsetenv("WINGET_TOKEN"); err != nil {
			return err
		}
		return submit(r, tag, dir, args[3], token)
	}
	return usage
}

// verify downloads the archives of a published stable release and checks them against
// checksums.txt and the attestations of release.yml at that tag.
func verify(r runner, tag, dir string) error {
	out, err := r(nil, "gh", "release", "view", tag, "--repo", repo, "--json", "tagName,isDraft,isPrerelease")
	if err != nil {
		return err
	}
	var release struct {
		TagName      string
		IsDraft      bool
		IsPrerelease bool
	}
	if err := json.Unmarshal(out, &release); err != nil {
		return fmt.Errorf("read release %s: %w", tag, err)
	}
	if release.TagName != tag || release.IsDraft || release.IsPrerelease {
		return fmt.Errorf("%s is not a published stable release", tag)
	}

	names := []string{"checksums.txt"}
	for _, name := range archives {
		names = append(names, name)
	}
	slices.Sort(names)
	download := []string{"release", "download", tag, "--repo", repo, "--dir", dir, "--clobber"}
	for _, name := range names {
		download = append(download, "--pattern", name)
	}
	if _, err := r(nil, "gh", download...); err != nil {
		return err
	}

	for _, name := range names {
		if _, err := r(nil, "gh", "attestation", "verify", filepath.Join(dir, name),
			"--repo", repo,
			"--signer-workflow", repo+"/.github/workflows/release.yml",
			"--source-ref", "refs/tags/"+tag,
			"--deny-self-hosted-runners"); err != nil {
			return fmt.Errorf("attestation of %s: %w", name, err)
		}
	}
	if _, err := checksums(dir); err != nil {
		return err
	}
	fmt.Printf("verified %s: %s\n", tag, strings.Join(names, ", "))
	return nil
}

// checksums returns the SHA-256 of each archive in dir by architecture, after matching
// it against checksums.txt.
func checksums(dir string) (map[string]string, error) {
	f, err := os.Open(filepath.Join(dir, "checksums.txt"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	listed := map[string]string{}
	for s := bufio.NewScanner(f); s.Scan(); {
		if fields := strings.Fields(s.Text()); len(fields) == 2 {
			listed[strings.TrimPrefix(fields[1], "*")] = fields[0]
		}
	}
	sums := map[string]string{}
	for arch, name := range archives {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256(data)
		sum := hex.EncodeToString(digest[:])
		if listed[name] != sum {
			return nil, fmt.Errorf("%s: SHA256 %s does not match checksums.txt (%q)", name, sum, listed[name])
		}
		sums[arch] = sum
	}
	return sums, nil
}

// submitted reports why version needs no new pull request, or "" if it needs one.
func submitted(r runner, version string) (string, error) {
	// A closed, unmerged pull request does not count, so a rejected version can be retried.
	out, err := r(nil, "gh", "pr", "list", "--repo", upstream, "--state", "all", "--limit", "100",
		"--search", packageID+" "+version+" in:title", "--json", "title,state,url")
	if err != nil {
		return "", err
	}
	var prs []struct{ Title, State, URL string }
	if err := json.Unmarshal(out, &prs); err != nil {
		return "", fmt.Errorf("read pull requests: %w", err)
	}
	for _, pr := range prs {
		words := strings.Fields(pr.Title)
		if (pr.State == "OPEN" || pr.State == "MERGED") && !strings.HasPrefix(pr.Title, "Remove") &&
			slices.Contains(words, packageID) && slices.Contains(words, version) {
			return fmt.Sprintf("pull request is %s: %s", strings.ToLower(pr.State), pr.URL), nil
		}
	}

	out, err = r(nil, "gh", "api", "repos/"+upstream+"/contents/"+manifestRoot, "--jq", ".[].name")
	if err != nil {
		if strings.Contains(err.Error(), "HTTP 404") {
			return "", fmt.Errorf("%s is not in %s yet; merge its first manifest, then run this again", packageID, upstream)
		}
		return "", err
	}
	if slices.Contains(strings.Fields(string(out)), version) {
		return "the manifest is already in " + upstream, nil
	}
	return "", nil
}

func submit(r runner, tag, dir, komac, token string) error {
	version := strings.TrimPrefix(tag, "v")
	reason, err := submitted(r, version)
	if err != nil {
		return err
	}
	if reason != "" {
		fmt.Printf("skipping %s %s: %s\n", packageID, version, reason)
		return nil
	}
	if token == "" {
		return errors.New("WINGET_TOKEN is not set")
	}
	sums, err := checksums(dir)
	if err != nil {
		return err
	}
	out, err := os.MkdirTemp("", "winget-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(out)

	urls := map[string]string{}
	for arch, name := range archives {
		urls[arch] = "https://github.com/" + repo + "/releases/download/" + tag + "/" + name
	}
	env := komacEnv(os.Environ(), token)
	// Never pass --replace: existing versions stay in the repository.
	// submitted has checked for pull requests; komac would also stop on a closed one.
	if _, err := r(env, komac, "update", packageID, "--version", version,
		"--urls", urls["x64"], urls["arm64"],
		"--output", out, "--exit", "--skip-pr-check"); err != nil {
		return err
	}
	manifests := filepath.Join(out, filepath.FromSlash(manifestRoot), version)
	// komac downloads the archives again, so check that it saw the verified bytes.
	if err := checkManifest(filepath.Join(manifests, packageID+".installer.yaml"), version, urls, sums); err != nil {
		return err
	}
	log, err := r(env, komac, "submit", manifests, "--yes")
	os.Stdout.Write(log)
	return err
}

// komacEnv replaces the workflow's tokens with the submission token.
func komacEnv(environ []string, token string) []string {
	env := slices.DeleteFunc(slices.Clone(environ), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return name == "GH_TOKEN" || name == "GITHUB_TOKEN" || name == "WINGET_TOKEN" || name == "CI"
	})
	return append(env, "GITHUB_TOKEN="+token, "CI=true")
}

type installerFields struct {
	InstallerType        string `yaml:"InstallerType"`
	NestedInstallerType  string `yaml:"NestedInstallerType"`
	NestedInstallerFiles []struct {
		RelativeFilePath     string `yaml:"RelativeFilePath"`
		PortableCommandAlias string `yaml:"PortableCommandAlias"`
	} `yaml:"NestedInstallerFiles"`
}

// checkManifest requires exactly the verified x64 and arm64 portable archives.
// Installer fields override the ones at the root of the manifest.
func checkManifest(path, version string, urls, sums map[string]string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var m struct {
		PackageIdentifier string `yaml:"PackageIdentifier"`
		PackageVersion    string `yaml:"PackageVersion"`
		installerFields   `yaml:",inline"`
		Installers        []struct {
			Architecture    string `yaml:"Architecture"`
			InstallerURL    string `yaml:"InstallerUrl"`
			InstallerSHA256 string `yaml:"InstallerSha256"`
			installerFields `yaml:",inline"`
		} `yaml:"Installers"`
	}
	if err := yaml.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	if m.PackageIdentifier != packageID || m.PackageVersion != version {
		return fmt.Errorf("manifest is for %s %s", m.PackageIdentifier, m.PackageVersion)
	}
	if len(m.Installers) != len(urls) {
		return fmt.Errorf("manifest has %d installers, want %d", len(m.Installers), len(urls))
	}
	seen := map[string]bool{}
	for _, in := range m.Installers {
		arch := in.Architecture
		if urls[arch] == "" || seen[arch] {
			return fmt.Errorf("unexpected installer architecture %q", arch)
		}
		seen[arch] = true
		if in.InstallerURL != urls[arch] || !strings.EqualFold(in.InstallerSHA256, sums[arch]) {
			return fmt.Errorf("%s: URL or SHA256 differs from the verified archive", arch)
		}
		kind, nested, files := in.InstallerType, in.NestedInstallerType, in.NestedInstallerFiles
		if kind == "" {
			kind = m.InstallerType
		}
		if nested == "" {
			nested = m.NestedInstallerType
		}
		if len(files) == 0 {
			files = m.NestedInstallerFiles
		}
		// Without an alias WinGet names the command after the file, which is also lafke.
		if kind != "zip" || nested != "portable" || len(files) != 1 || files[0].RelativeFilePath != "lafke.exe" ||
			(files[0].PortableCommandAlias != "" && files[0].PortableCommandAlias != "lafke") {
			return fmt.Errorf("%s: installer is not the portable lafke.exe in a zip", arch)
		}
	}
	return nil
}
