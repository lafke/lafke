package collector

import (
	"context"
	"encoding/json"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/system"
)

const systemVersion = "/System/Library/CoreServices/SystemVersion.plist"

var plistString = regexp.MustCompile(`<key>([^<]+)</key>\s*<string>([^<]*)</string>`)

// plist reads the string values of a property list. Binary ones are converted by the
// system's own plutil.
func plist(ctx context.Context, env system.Env, file string) (map[string]string, error) {
	raw, err := env.ReadFile(file)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	if strings.HasPrefix(string(raw), "bplist") {
		converted, err := env.Run(ctx, "plutil", "-convert", "json", "-o", "-", env.Real(file))
		if err != nil {
			return nil, err
		}
		var doc map[string]any
		if err := json.Unmarshal(converted, &doc); err != nil {
			return nil, err
		}
		for k, v := range doc {
			if s, ok := v.(string); ok {
				out[k] = s
			}
		}
		return out, nil
	}
	for _, m := range plistString.FindAllStringSubmatch(string(raw), -1) {
		if _, ok := out[m[1]]; !ok {
			out[m[1]] = m[2]
		}
	}
	return out, nil
}

func collectDarwin(ctx context.Context, env system.Env, inv *inventory.Inventory) {
	o := &inv.OS
	o.ID, o.Name = "macos", "macOS"
	if v, err := plist(ctx, env, systemVersion); err == nil && v["ProductVersion"] != "" {
		o.Version, o.Build = v["ProductVersion"], v["ProductBuildVersion"]
		inv.Record("os", inventory.StatusComplete, "")
	} else {
		inv.Record("os", inventory.StatusFailed, "cannot read the macOS version")
	}
	if out, err := env.Run(ctx, "uname", "-r"); err == nil {
		o.Kernel = strings.TrimSpace(string(out))
	}
	// Under Rosetta the program's architecture is not the machine's.
	if out, err := env.Run(ctx, "sysctl", "-n", "hw.optional.arm64"); err == nil && strings.TrimSpace(string(out)) == "1" {
		o.Arch = "arm64"
	}
	homebrew(env, inv)
	applications(ctx, env, inv)
}

// homebrew reads the Cellar and Caskroom, which hold one directory per installed version.
func homebrew(env system.Env, inv *inventory.Inventory) {
	found := false
	for _, prefix := range []string{"/opt/homebrew", "/usr/local"} {
		for _, store := range []string{"Cellar", "Caskroom"} {
			root := path.Join(prefix, store)
			names, err := env.ReadDir(root)
			if err != nil {
				if system.Denied(err) {
					inv.Record("homebrew", inventory.StatusFailed, "permission denied")
				}
				continue
			}
			found = true
			for _, n := range names {
				versions, err := env.ReadDir(path.Join(root, n.Name()))
				if err != nil {
					continue
				}
				for _, v := range versions {
					if !v.IsDir() || strings.HasPrefix(v.Name(), ".") {
						continue
					}
					inv.Components = append(inv.Components, inventory.Component{
						Kind: inventory.KindPackage, Ecosystem: "brew", Name: n.Name(), Version: v.Name(), Origin: "homebrew",
						Paths: []string{path.Join(root, n.Name(), v.Name())}, Evidence: "Homebrew " + store,
					})
				}
			}
		}
	}
	if found {
		inv.Record("homebrew", inventory.StatusComplete, "")
	}
}

func applications(ctx context.Context, env system.Env, inv *inventory.Inventory) {
	dirs := []string{"/Applications", "/Applications/Utilities"}
	if env.Home != "" {
		dirs = append(dirs, path.Join(filepath.ToSlash(env.Home), "Applications"))
	}
	unreadable := 0
	for _, dir := range dirs {
		for _, app := range env.Glob(dir + "/*.app") {
			v, err := plist(ctx, env, path.Join(filepath.ToSlash(app), "Contents/Info.plist"))
			version := v["CFBundleShortVersionString"]
			if err != nil || version == "" {
				unreadable++
				continue
			}
			inv.Components = append(inv.Components, inventory.Component{
				Kind: inventory.KindApplication, Ecosystem: "macos-app", Name: strings.TrimSuffix(filepath.Base(app), ".app"),
				Version: version, Origin: "application", Paths: []string{env.Display(app)}, Evidence: "Info.plist",
			})
		}
	}
	if unreadable > 0 {
		inv.Record("applications", inventory.StatusUnchecked, plural(unreadable, "application")+" without a readable version")
		return
	}
	inv.Record("applications", inventory.StatusComplete, "")
}
