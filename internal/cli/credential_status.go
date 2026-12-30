package cli

import (
	"context"
	"path/filepath"
	"strings"
	"time"

	"github.com/lafke/lafke/internal/external"
	"github.com/lafke/lafke/internal/finding"
)

// An index entry establishes the state of a path only. The file may have
// changed since staging, even when the index matches HEAD.
func describeCredentials(ctx context.Context, root string, fs []finding.Finding) {
	states := map[string]string{}
	for _, f := range fs {
		if strings.HasPrefix(f.ID, "sast:secrets/") && f.Location != nil && filepath.IsLocal(f.Location.File) {
			states[f.Location.File] = "unknown"
		}
	}
	if len(states) > 0 {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		var paths []string
		size := 0
		for name := range states {
			if size+len(name) > 7000 && len(paths) > 0 {
				readGitStates(ctx, root, paths, states)
				paths = nil
				size = 0
			}
			paths = append(paths, name)
			size += len(name) + 1
		}
		readGitStates(ctx, root, paths, states)
	}
	for i := range fs {
		f := &fs[i]
		if !strings.HasPrefix(f.ID, "sast:secrets/") {
			continue
		}
		state := "unknown"
		if f.Location != nil && states[f.Location.File] != "" {
			state = states[f.Location.File]
		}
		f.Title = "Possible credential in working tree (Git status unknown)"
		advice := "Check whether the file is tracked or shared."
		switch state {
		case "ignored", "untracked":
			f.Title = "Possible credential in an " + state + " file"
			advice = "Keep this file out of version control and check for earlier copies."
		case "staged":
			f.Title = "Possible credential in a file with staged changes"
			advice = "Review the staged version and remove any credential before committing."
		case "tracked":
			f.Title = "Possible credential in a tracked file"
			advice = "Check the index and history for the credential and remove any recorded copies."
		}
		f.Detail = strings.TrimSpace(f.Detail + " Git status describes the path. This scan does not establish whether the value was committed or shared.")
		f.Remediation = advice + " Store genuine credentials securely and rotate them if exposed."
	}
}

func readGitStates(ctx context.Context, root string, paths []string, states map[string]string) {
	// Read index metadata only. Avoid status and worktree diffs, which may
	// execute repository-configured clean filters.
	git := func(args ...string) (string, error) {
		cmd := []string{"-c", "core.fsmonitor=false", "--literal-pathspecs", "-C", root}
		cmd = append(cmd, args...)
		cmd = append(cmd, "--")
		out, err := external.Run(ctx, "git", append(cmd, paths...)...)
		return string(out), err
	}
	entries, err := git("ls-files", "-t", "-z", "--cached", "--others", "--exclude-standard")
	if err != nil {
		return
	}
	ignored, err := git("ls-files", "-z", "--others", "--ignored", "--exclude-standard")
	if err != nil {
		return
	}
	staged, err := git("diff", "--cached", "--name-only", "--relative", "--no-renames", "--no-ext-diff", "--no-textconv", "-z")
	if err != nil {
		return
	}
	for record := range strings.SplitSeq(entries, "\x00") {
		tag, name, ok := strings.Cut(record, " ")
		if !ok || states[name] == "" {
			continue
		}
		switch tag {
		case "H", "S":
			states[name] = "tracked"
		case "?":
			states[name] = "untracked"
		}
	}
	for name := range strings.SplitSeq(ignored, "\x00") {
		if states[name] != "" {
			states[name] = "ignored"
		}
	}
	for name := range strings.SplitSeq(staged, "\x00") {
		if states[name] == "tracked" {
			states[name] = "staged"
		}
	}
}
