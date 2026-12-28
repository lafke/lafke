package cli

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
	"time"

	"github.com/lafke/lafke/internal/engine"
	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/matcher"
	"github.com/lafke/lafke/internal/image"
	"github.com/lafke/lafke/internal/signature"
	pkgpolicy "github.com/lafke/lafke/pkg/policy"
	"github.com/spf13/cobra"
)

// imageSecrets is the engine's secret detection, when the engine is installed.
func imageSecrets() image.SecretScanner {
	if !engine.Available() {
		return nil
	}
	return engine.SecretContents
}

func newRootfsCommand(opts *options) *cobra.Command {
	var failOn, arch string
	var statements vexInput
	cmd := &cobra.Command{
		Use:   "rootfs <directory>",
		Short: "Scan an unpacked root file system",
		Long: `Scan a Linux root file system that was unpacked into a directory: operating
system packages, language runtimes and packages, risky permissions and, with the
lafke engine installed, secrets.

Nothing in the directory is executed, symbolic links never lead outside it, and no
network is used. Advisories come from the local database: lafke host db update
--source with the distribution (such as debian:trixie) and --source libraries.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFileScan(cmd, opts, failOn, statements, func(load matcher.Loader, now time.Time) (finding.Report, inventory.Inventory, error) {
				root, err := os.OpenRoot(args[0])
				if err != nil {
					return finding.Report{}, inventory.Inventory{}, err
				}
				defer root.Close()
				fsys, ok := root.FS().(fs.ReadLinkFS)
				if !ok {
					return finding.Report{}, inventory.Inventory{}, errors.New("links cannot be read on this system")
				}
				return image.Rootfs(cmd.Context(), fsys, arch, image.Options{Load: load, Now: now, Secrets: imageSecrets()})
			})
		},
	}
	addFailOn(cmd, &failOn)
	statements.flags(cmd)
	cmd.Flags().StringVar(&arch, "arch", runtime.GOARCH, "processor architecture the file system is built for")
	return cmd
}

// nativeImageScan analyzes an image with lafke's own reader.
func nativeImageScan(cmd *cobra.Command, opts *options, target, platform, failOn string, statements vexInput, signed signatureInput, archive, registryAuth bool) error {
	var signer signature.Signer
	if signed.given() {
		var err error
		if signer, err = signed.check(archive); err != nil {
			return opErr(err)
		}
	}
	return runFileScan(cmd, opts, failOn, statements, func(load matcher.Loader, now time.Time) (finding.Report, inventory.Inventory, error) {
		none := func(err error) (finding.Report, inventory.Inventory, error) {
			return finding.Report{}, inventory.Inventory{}, err
		}
		var img *image.Image
		var err error
		registry := image.NewRegistry()
		if registryAuth {
			registry.Credentials = image.DockerCredentials
		}
		if archive {
			img, err = image.Open(cmd.Context(), target, platform)
		} else {
			net, netErr := hostNetwork(opts)
			if netErr != nil {
				return none(netErr)
			}
			if net.ResolvedMode() != pkgpolicy.ModeAllowAll {
				return none(errors.New("image registry access requires --network allow-all; use --archive for offline input"))
			}
			img, err = registry.Pull(cmd.Context(), target, platform)
		}
		if err != nil {
			return none(err)
		}
		defer img.Close()
		report, inv, err := image.Analyze(cmd.Context(), img, image.Options{Load: load, Now: now, Secrets: imageSecrets()})
		if err == nil && signed.given() {
			err = signed.verifyImage(cmd.Context(), registry, img, signer, &report)
		}
		return report, inv, err
	})
}
