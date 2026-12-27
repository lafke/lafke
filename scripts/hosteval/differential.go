package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"

	"github.com/lafke/lafke/internal/finding"
)

type trackerRelease struct {
	Status string `json:"status"`
	Fixed  string `json:"fixed_version"`
}

type trackerCVE struct {
	Releases map[string]trackerRelease `json:"releases"`
}

type pair struct{ source, version, cve string }

// differential checks a report against the tracker, using none of lafke's matching or
// version ordering. Kernel packages are left out: only the running image is matched,
// and which one runs is not something the tracker says.
func differential(w io.Writer, reportPath, trackerPath string) error {
	var report finding.Report
	var tracker map[string]map[string]trackerCVE
	for path, v := range map[string]any{reportPath: &report, trackerPath: &tracker} {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, v); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	if report.Scan == nil || report.Scan.Platform.OS != "debian" {
		return errors.New("the report must be of a Debian system")
	}
	codename, err := exec.Command("sh", "-c", `. /etc/os-release; printf %s "$VERSION_CODENAME"`).Output()
	if err != nil {
		return err
	}
	installed, err := exec.Command("dpkg-query", "-W", "-f=${db:Status-Status}\t${source:Package}\t${source:Version}\n").Output()
	if err != nil {
		return err
	}

	got := map[pair]string{}
	for _, f := range report.Findings {
		rest, ok := strings.CutPrefix(f.Subject, "host:deb:")
		if !ok {
			continue
		}
		source, version, ok := strings.Cut(rest, "@")
		if !ok || f.Advisory == nil {
			continue
		}
		p := pair{source, version, f.Advisory.IDs[0]}
		if strings.HasPrefix(f.ID, "known-vulnerability:") {
			got[p] = vulnerable
		} else {
			got[p] = unknown
		}
	}

	var result score
	seen := map[pair]bool{}
	lines := strings.Split(string(bytes.TrimSpace(installed)), "\n")
	slices.Sort(lines)
	for _, line := range slices.Compact(lines) {
		f := strings.Split(line, "\t")
		if len(f) != 3 || f[0] != "installed" || f[1] == "linux" || strings.HasPrefix(f[1], "linux-signed") {
			continue
		}
		source, version := f[1], f[2]
		for cve, entry := range tracker[source] {
			release, ok := entry.Releases[string(codename)]
			if !ok {
				continue
			}
			want := fixed
			switch release.Status {
			case "open":
				want = vulnerable
			case "resolved":
				if release.Fixed != "" && release.Fixed != "0" {
					older, err := dpkgLess(version, release.Fixed)
					if err != nil {
						return err
					}
					if older {
						want = vulnerable
					}
				}
			default:
				want = unknown
			}
			p := pair{source, version, cve}
			seen[p] = true
			answer, ok := got[p]
			if !ok {
				answer = fixed
			}
			result.add(source+" "+version+" "+cve, want, answer)
		}
	}
	for p, answer := range got {
		if !seen[p] && !strings.HasPrefix(p.source, "linux") {
			result.add(p.source+" "+p.version+" "+p.cve+" (not in the tracker)", fixed, answer)
		}
	}
	slices.Sort(result.wrong)
	fmt.Fprintf(w, "Debian %s, installed source packages against the security tracker, kernel excluded\n", codename)
	result.print(w)
	if len(result.wrong) > 0 {
		return fmt.Errorf("%d pairs differ from the tracker", len(result.wrong))
	}
	return nil
}

func dpkgLess(a, b string) (bool, error) {
	err := exec.Command("dpkg", "--compare-versions", a, "lt", b).Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return false, nil
	}
	return err == nil, err
}
