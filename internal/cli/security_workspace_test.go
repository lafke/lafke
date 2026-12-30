package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/lafke/lafke/internal/cli"
	"github.com/lafke/lafke/internal/engine/enginetest"
)

func TestSecurityWorkspaceReports(t *testing.T) {
	enginetest.Require(t)
	isolateHome(t)
	root := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		file := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("pnpm-workspace.yaml", "packages:\n  - 'apps/*'\n")
	write("pnpm-lock.yaml", `lockfileVersion: '9.0'
importers:
  apps/site:
    dependencies:
      lib: {specifier: 1.0.0, version: 1.0.0}
  apps/docs:
    devDependencies:
      lib: {specifier: 1.0.0, version: 1.0.0}
packages:
  lib@1.0.0: {}
`)
	write("apps/site/package.json", `{"name":"site"}`)
	write("apps/docs/package.json", `{"name":"docs"}`)
	write("apps/site/tools/package-lock.json", securityLock)
	write("services/web/package-lock.json", securityLock)
	write("node_modules/ignored/package-lock.json", securityLock)
	args := []string{"security", root, "--offline", "--recursive-dependencies", "--no-progress"}
	run := func(code int, flags ...string) []byte {
		t.Helper()
		data, err := execCLI(t, "", append(args, flags...)...)
		if got := cli.ExitStatus(err); got != code {
			t.Fatalf("exit %d, want %d: %v", got, code, err)
		}
		return data
	}
	report := securityReport(t, run(0, "--format", "json", "--no-fail"))
	paths := map[string]int{}
	for _, f := range report.Findings {
		if f.ID == "vulnerability-unchecked" {
			if f.Location == nil {
				t.Fatal("missing project location")
			}
			paths[f.Location.File]++
		}
	}
	if len(paths) != 3 || paths["lafke.lock"] != 1 || paths["apps/site/tools/lafke.lock"] != 1 || paths["services/web/lafke.lock"] != 1 {
		t.Fatalf("unexpected project counts %v", paths)
	}
	run(1, "--format", "json", "--fail-on", "medium")
	sarif := func(code int) map[string]string {
		t.Helper()
		var log struct {
			Version string
			Runs    []struct {
				Results []struct {
					RuleID              string
					PartialFingerprints map[string]string
					Locations           []struct {
						PhysicalLocation struct{ ArtifactLocation struct{ URI string } }
					}
				}
			}
		}
		if err := json.Unmarshal(run(code, "--format", "sarif", "--no-fail"), &log); err != nil {
			t.Fatal(err)
		}
		if log.Version != "2.1.0" || len(log.Runs) != 1 {
			t.Fatal("invalid SARIF envelope")
		}
		ids := map[string]string{}
		for _, r := range log.Runs[0].Results {
			if r.RuleID != "vulnerability-unchecked" {
				continue
			}
			if len(r.Locations) != 1 {
				t.Fatal("missing SARIF location")
			}
			file := r.Locations[0].PhysicalLocation.ArtifactLocation.URI
			fp := r.PartialFingerprints["lafke/v1"]
			if paths[file] != 1 || fp == "" || ids[file] != "" {
				t.Fatalf("unexpected SARIF result for %s", file)
			}
			ids[file] = fp
		}
		return ids
	}
	full := sarif(0)
	if len(full) != 3 {
		t.Fatal("SARIF lost a dependency project")
	}
	write("services/web/package-lock.json", "{")
	partial := securityReport(t, run(2, "--format", "json", "--no-fail"))
	failures := 0
	for _, f := range partial.Findings {
		if f.ID == "security:dependencies-incomplete" && f.Subject == "services/web" {
			failures++
		}
	}
	if failures != 1 {
		t.Fatal("expected a single failed child project")
	}
	remaining := sarif(2)
	if len(remaining) != 2 || remaining["lafke.lock"] != full["lafke.lock"] || remaining["apps/site/tools/lafke.lock"] != full["apps/site/tools/lafke.lock"] {
		t.Fatal("failed child changed other project identities")
	}
	if full["lafke.lock"] == full["apps/site/tools/lafke.lock"] || full["lafke.lock"] == full["services/web/lafke.lock"] || full["apps/site/tools/lafke.lock"] == full["services/web/lafke.lock"] {
		t.Fatal("identical package findings from distinct projects share a SARIF fingerprint")
	}
}
