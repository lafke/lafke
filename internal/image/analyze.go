package image

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/lafke/lafke/internal/artifact"
	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/collector"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/matcher"
	"github.com/lafke/lafke/internal/host/system"
	"github.com/lafke/lafke/internal/imagefs"
)

// Options selects how a file system is analyzed.
type Options struct {
	Load matcher.Loader
	Now  time.Time
	// Secrets looks for credentials in file contents. Nil leaves them unchecked.
	Secrets SecretScanner
}

// collect reads what is installed in a file system: operating system packages,
// runtimes and the language packages that no operating system package owns.
func collect(ctx context.Context, fsys imagefs.FS, arch string) (inventory.Inventory, []finding.ArtifactFile, map[string]bool, error) {
	env := system.Env{GOOS: "linux", GOARCH: arch, Image: &fsys}
	inv := collector.Collect(ctx, env)
	// A scratch or distroless image may have no os-release at all.
	for i, c := range inv.Checks {
		if c.Name == "os" && c.Status == inventory.StatusFailed && !env.Exists("/etc/os-release") {
			inv.Checks[i] = inventory.Check{Name: "os", Status: inventory.StatusUnchecked, Detail: "no os-release file, so the distribution is unknown"}
		}
	}
	collector.Runtimes(env, &inv)

	owned := map[string]bool{}
	for _, name := range collector.Owned(ctx, env) {
		name = strings.TrimPrefix(name, "/")
		// Package file lists may name a path through a linked directory, as /lib is.
		if dir, err := fsys.Resolve(path.Dir(name)); err == nil {
			owned[path.Join(dir, path.Base(name))] = true
		}
	}

	s := artifact.NewScanner(ctx, artifact.DefaultLimits())
	s.Installed = true
	s.Skip = func(name string) bool {
		// Kernel file systems of an unpacked root hold nothing installed.
		top, _, _ := strings.Cut(name, "/")
		return owned[name] || top == "proc" || top == "sys" || top == "dev"
	}
	s.Dir(fsys, "")
	res := s.Finish()
	inv.Components = append(inv.Components, res.Components...)
	inv.Checks = append(inv.Checks, res.Checks...)
	return inv, res.Files, owned, ctx.Err()
}

// Rootfs analyzes an unpacked root file system.
func Rootfs(ctx context.Context, fsys fs.ReadLinkFS, arch string, o Options) (finding.Report, inventory.Inventory, error) {
	root := imagefs.New(fsys)
	if _, err := root.ReadDir("."); err != nil {
		return finding.Report{}, inventory.Inventory{}, err
	}
	inv, files, owned, err := collect(ctx, root, arch)
	if err != nil {
		return finding.Report{}, inventory.Inventory{}, err
	}
	found, checks := secrets(ctx, o.Secrets, root, owned, nil)
	found = append(found, permissions(root)...)
	inv.Checks = append(inv.Checks, checks...)
	if len(inv.Components) == 0 {
		inv.Record("system-packages", inventory.StatusFailed, "no installed software was found; is this a root file system?")
	}
	report := artifact.Assemble("rootfs", inv, files, found, o.Load, o.Now)
	inv.Normalize()
	return report, inv, nil
}

// Analyze reports what a loaded image holds.
func Analyze(ctx context.Context, img *Image, o Options) (finding.Report, inventory.Inventory, error) {
	fsys := img.Tree.FS()
	inv, files, owned, err := collect(ctx, fsys, img.Config.Architecture)
	if err != nil {
		return finding.Report{}, inventory.Inventory{}, err
	}
	if img.Config.OS != "" && img.Config.OS != "linux" {
		return finding.Report{}, inventory.Inventory{}, errors.New("only Linux images are analyzed, not " + img.Config.OS)
	}
	if len(img.Other) > 0 {
		slices.Sort(img.Other)
		inv.Record("platforms", inventory.StatusUnchecked, "other platforms of this image were not analyzed: "+strings.Join(img.Other, ", "))
	}
	if len(img.Tree.Skipped) > 0 {
		inv.Record("files", inventory.StatusFailed, "files over the size limit were not read: "+strings.Join(img.Tree.Skipped[:min(len(img.Tree.Skipped), 10)], ", "))
	}
	found, checks := secrets(ctx, o.Secrets, fsys, owned, img.Tree)
	inv.Checks = append(inv.Checks, checks...)
	found = append(found, configuration(img)...)
	found = append(found, permissions(fsys)...)
	report := artifact.Assemble("container", inv, files, found, o.Load, o.Now)
	inv.Normalize()
	return report, inv, nil
}
