package artifact

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/matcher"
)

// Tool names the report of an artifact scan.
const Tool = "artifact"

// Options selects how an artifact is scanned.
type Options struct {
	Load   matcher.Loader
	Now    time.Time
	Limits Limits
}

// Scan identifies the software in a file or directory and matches it against the
// local advisory database. It uses no network. The error is for a path that cannot
// be scanned at all; everything else is in the report.
func Scan(ctx context.Context, target string, o Options) (finding.Report, inventory.Inventory, error) {
	info, err := os.Stat(target)
	if err != nil {
		return finding.Report{}, inventory.Inventory{}, err
	}
	s := NewScanner(ctx, o.Limits)
	switch {
	case info.IsDir():
		// A root keeps every open inside the directory, whatever links it holds.
		root, err := os.OpenRoot(target)
		if err != nil {
			return finding.Report{}, inventory.Inventory{}, err
		}
		defer root.Close()
		s.Dir(root.FS(), "")
	case info.Mode().IsRegular():
		f, err := os.Open(target)
		if err != nil {
			return finding.Report{}, inventory.Inventory{}, err
		}
		defer f.Close()
		s.File(filepath.Base(target), info.Size(), f)
	default:
		return finding.Report{}, inventory.Inventory{}, errors.New("not a regular file or directory: " + target)
	}
	if err := ctx.Err(); errors.Is(err, context.Canceled) || errors.Is(err, fs.ErrClosed) {
		return finding.Report{}, inventory.Inventory{}, err
	}
	// Nothing identified is not the same as nothing vulnerable.
	if len(s.Files) == 0 && len(s.Components) == 0 && len(s.notes) == 0 {
		s.failed("nothing lafke reads was found", filepath.Base(target))
	}
	res := s.Finish()
	inv := inventory.Inventory{Components: res.Components, Checks: res.Checks}
	report := Assemble(Tool, inv, res.Files, res.Findings, o.Load, o.Now)
	inv.Normalize()
	return report, inv, nil
}

// Assemble matches an inventory and builds the report every scanner of files emits.
func Assemble(tool string, inv inventory.Inventory, files []finding.ArtifactFile, found []finding.Finding, load matcher.Loader, now time.Time) finding.Report {
	inv.Normalize()
	r := matcher.Match(inv, load, now)
	checks := append(append([]finding.Check{}, inv.Checks...), r.Checks...)
	findings := append(r.Findings, found...)
	report := finding.New(tool, append(findings, finding.Gaps(tool, checks)...))
	data := append([]finding.DataSource{}, r.Data...)
	report.Scan = &finding.Scan{
		Status: finding.ScanStatus(checks), Components: len(inv.Components), Checks: checks, Data: data, Files: files,
		Platform: finding.Platform{OS: inv.OS.ID, Name: inv.OS.Name, Version: inv.OS.Version, Arch: inv.OS.Arch},
	}
	return report
}
