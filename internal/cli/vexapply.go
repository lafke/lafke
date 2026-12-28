package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/vex"
	"github.com/spf13/cobra"
)

// vexInput is the received VEX documents a scan applies.
type vexInput struct {
	files, authors []string
}

func (v *vexInput) flags(cmd *cobra.Command) {
	cmd.Flags().StringArrayVar(&v.files, "vex", nil, "apply an OpenVEX or CycloneDX VEX file (repeatable)")
	cmd.Flags().StringArrayVar(&v.authors, "vex-author", nil, "author whose VEX statements are trusted (repeatable)")
}

func (v vexInput) load() ([]vex.Received, error) {
	if len(v.files) == 0 {
		if len(v.authors) > 0 {
			return nil, errors.New("--vex-author needs --vex")
		}
		return nil, nil
	}
	if len(v.authors) == 0 || slices.Contains(v.authors, "") {
		return nil, errors.New("--vex needs --vex-author: say whose statements to trust")
	}
	var out []vex.Received
	for _, path := range v.files {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		d, err := vex.Read(filepath.Base(path), f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, d)
	}
	return out, nil
}

func applyVEX(report finding.Report, inv inventory.Inventory, documents []vex.Received, authors []string) finding.Report {
	if len(documents) == 0 {
		return report
	}
	return vex.Apply(report, func(f finding.Finding) []string {
		var out []string
		for _, c := range inv.Components {
			a := f.Advisory
			if (c.Name == a.Component || c.SourceName() == a.Component) && (c.Version == a.Installed || c.Upstream() == a.Installed) {
				if p := inventory.PURL(c, inv.OS); !slices.Contains(out, p) {
					out = append(out, p)
				}
			}
		}
		return out
	}, documents, authors)
}
