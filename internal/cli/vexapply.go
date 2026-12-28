package cli

import (
	"errors"
	"slices"
	"time"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/signature"
	"github.com/lafke/lafke/internal/vex"
	p "github.com/lafke/lafke/pkg/policy"
	"github.com/spf13/cobra"
)

// vexInput is the received VEX documents a scan applies.
type vexInput struct {
	files, unsigned []string
	trust           string
}

func (v *vexInput) flags(cmd *cobra.Command) {
	cmd.Flags().StringArrayVar(&v.files, "vex", nil, "apply an OpenVEX or CycloneDX VEX file (repeatable)")
	cmd.Flags().StringVar(&v.trust, "vex-trust", "", "file naming who must have signed each VEX author's documents")
	cmd.Flags().StringArrayVar(&v.unsigned, "vex-unsigned-author", nil, "accept unsigned VEX documents of this author, on your own authority (repeatable)")
}

func (v vexInput) given() bool { return len(v.files) > 0 || len(v.unsigned) > 0 || v.trust != "" }

func (v vexInput) load(opts *options) ([]vex.Received, error) {
	if len(v.files) == 0 {
		if v.given() {
			return nil, errors.New("--vex-trust and --vex-unsigned-author need --vex")
		}
		return nil, nil
	}
	if v.trust == "" && len(v.unsigned) == 0 || slices.Contains(v.unsigned, "") {
		return nil, errors.New("--vex needs --vex-trust, or --vex-unsigned-author for documents without a signature")
	}
	var trust vex.Trust
	if v.trust != "" {
		var err error
		if trust, err = vex.LoadTrust(v.trust); err != nil {
			return nil, err
		}
	}
	trust.Unsigned = v.unsigned
	net, err := hostNetwork(opts)
	if err != nil {
		return nil, err
	}
	verifier := signature.Verifier{Root: signature.Trusted(trust.TrustedRoot, net.ResolvedMode() == p.ModeOffline)}
	var out []vex.Received
	for _, path := range v.files {
		d, err := vex.Open(path, trust, verifier, time.Now())
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

func applyVEX(report finding.Report, inv inventory.Inventory, documents []vex.Received) finding.Report {
	if len(documents) == 0 {
		return report
	}
	return vex.Apply(report, func(f finding.Finding) []string {
		var out []string
		for _, c := range inv.Components {
			a := f.Advisory
			if (c.Name == a.Component || c.SourceName() == a.Component) && (c.Version == a.Installed || c.Upstream() == a.Installed) {
				if purl := inventory.PURL(c, inv.OS); !slices.Contains(out, purl) {
					out = append(out, purl)
				}
			}
		}
		return out
	}, documents)
}
