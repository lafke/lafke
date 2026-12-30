package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/lafke/lafke/internal/engine"
	"github.com/lafke/lafke/internal/runrecord"
	"github.com/lafke/lafke/schemas"
)

func TestSourceReports(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script")
	}
	for _, command := range []string{"sast", "security"} {
		for _, tc := range []struct {
			status, format, stop string
			noFail               bool
			code                 int
		}{
			{"finished", "json", "null", false, 1},
			{"partial", "json", "null", true, 0},
			{"partial", "markdown", "null", false, 1},
			{"stopped", "sarif", `{"stage":"source","reason":"deadline_exceeded"}`, true, 2},
			{"stopped", "json", `{"stage":"source","reason":{"work_budget_exceeded":"project"}}`, true, 2},
		} {
			t.Run(command+"/"+tc.status+"/"+tc.format, func(t *testing.T) {
				dir := t.TempDir()
				project := t.TempDir()
				fake := filepath.Join(dir, "engine")
				coverage := `{"files":[{"path":"main.js","status":"analyzed"}]}`
				extra := ""
				if tc.status == "partial" {
					coverage = `{"files":[{"path":"main.js","status":"incomplete"}],"unresolved_imports":{"main.js":["./other"]},"libraries":{"rejected":2,"over_budget":3,"inputs":{"private.js":"partial","a":"parsed","b":"unreadable","c":"failed"}}}`
				}
				if tc.status == "stopped" {
					coverage = `{"files":[{"path":"main.js","status":"visited"}]}`
					extra = `,{"id":"sast:analysis-incomplete","severity":"info","title":"Project analysis stopped"}`
				}
				raw := `{"status":"` + tc.status + `","discovered_files":1,"coverage":` + coverage + `,"progress":{"work":{"project_work":2},"source_files_processed":1,"stop":` + tc.stop + `},"parser_bytes":15,"stage_us":{"source":20},"process_memory":{"rss_kib":42},"findings":[{"id":"sast:test","severity":"high","title":"Test finding","location":{"file":"main.js","line":1}}` + extra + `],"evidence":[{"finding_index":0,"cwe":"CWE-1"}]}`
				script := `#!/bin/sh
[ "$1" = analyze-report ] || exit 1
cat > "$0.request"
echo '` + raw + `'
`
				if err := os.WriteFile(fake, []byte(script), 0755); err != nil {
					t.Fatal(err)
				}
				t.Setenv(engine.EnvPath, fake)
				out := filepath.Join(dir, "details.json")
				sarif := filepath.Join(dir, "results.sarif")
				args := []string{command, project, "--sarif-output", sarif, "--offline", "--format", tc.format, "--analysis-output", out, "--no-progress"}
				if tc.noFail {
					args = append(args, "--no-fail")
				}
				if tc.status == "stopped" {
					args = append(args, "--analysis-timeout-ms", "0", "--max-project-work", "2")
				}
				summary := filepath.Join(dir, "coverage")
				record := filepath.Join(dir, "record")
				if command == "security" {
					args = append(args, "--coverage-output", summary, "--record", record, "--scope-id", "test")
				}
				root := NewRoot("v1", "test", "test")
				var buf, diagnostics bytes.Buffer
				root.SetOut(&buf)
				root.SetErr(&diagnostics)
				root.SetArgs(args)
				err := root.Execute()
				if got := strings.Contains(diagnostics.String(), "partial source analysis"); got != (tc.status == "partial") {
					t.Fatalf("unexpected diagnostics for %s: %q", tc.status, diagnostics.String())
				}
				if tc.status == "partial" && (!strings.Contains(diagnostics.String(), "1 incomplete file") || strings.Contains(diagnostics.String(), "main.js")) {
					t.Fatalf("expected a count without paths: %q", diagnostics.String())
				}
				if tc.status == "partial" && (!strings.Contains(diagnostics.String(), "third-party inputs: 2 rejected, 3 over budget, 1 unreadable, 1 partially parsed, 1 failed") || strings.Contains(diagnostics.String(), "private.js")) {
					t.Fatal("expected anonymous counts by cause")
				}
				var exit exitError
				if err != nil && !asExit(err, &exit) || exit.code != tc.code {
					t.Fatalf("exit %v, want %d", err, tc.code)
				}
				if !strings.Contains(buf.String(), "sast:test") {
					t.Fatal(buf.String())
				}
				if tc.format == "json" {
					if err := schemas.Validate(command+"-report.schema.json", buf.Bytes()); err != nil {
						t.Fatal(err)
					}
				}
				if tc.format == "sarif" && !json.Valid(buf.Bytes()) {
					t.Fatal(buf.String())
				}
				artifact, err := os.ReadFile(sarif)
				if err != nil || !json.Valid(artifact) || !bytes.Contains(artifact, []byte("sast:test")) || (command == "security" && !bytes.Contains(artifact, []byte("security:dependencies-unchecked"))) {
					t.Fatalf("SARIF %s %v", artifact, err)
				}
				if tc.format == "sarif" && !bytes.Equal(artifact, buf.Bytes()) {
					t.Fatal("SARIF outputs differ")
				}
				details, err := os.ReadFile(out)
				var got, want map[string]any
				if err != nil || json.Unmarshal(details, &got) != nil || json.Unmarshal([]byte(raw), &want) != nil {
					t.Fatalf("details %s %v", details, err)
				}
				expected := map[string]string{"finished": "complete", "partial": "partial", "stopped": "incomplete"}[tc.status]
				if strings.Contains(tc.stop, "deadline_exceeded") {
					expected = "timeout"
				}
				want["outcome"] = expected
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("details %s %v", details, err)
				}
				if tc.status == "stopped" {
					req, _ := os.ReadFile(fake + ".request")
					if !bytes.Contains(req, []byte(`"timeout_ms":0`)) || !bytes.Contains(req, []byte(`"max_project_work":2`)) {
						t.Fatal(string(req))
					}
				}
				if command == "security" {
					data, err := os.ReadFile(record)
					if err != nil {
						t.Fatal(err)
					}
					rec, err := runrecord.Read(bytes.NewReader(data))
					if err != nil || rec.Scopes[0].Complete != (tc.status == "finished") {
						t.Fatalf("record %s %v", data, err)
					}
					data, err = os.ReadFile(summary)
					if err != nil || bytes.Contains(data, []byte(`"state": "incomplete"`)) != (tc.status != "finished") {
						t.Fatalf("coverage %s %v", data, err)
					}
				}
			})
		}
	}
}

func TestAnalysisOutcomes(t *testing.T) {
	for _, tc := range []struct{ status, reason, want string }{
		{"finished", "", "complete"}, {"partial", "", "partial"}, {"legacy", "", "unknown"},
		{"stopped", `"deadline_exceeded"`, "timeout"}, {"stopped", `"cancelled"`, "cancelled"},
		{"stopped", `{"work_budget_exceeded":"project_work"}`, "incomplete"},
	} {
		a := engine.Analysis{Status: tc.status}
		if tc.reason != "" {
			if err := json.Unmarshal([]byte(`{"progress":{"stop":{"reason":`+tc.reason+`}}}`), &a); err != nil {
				t.Fatal(err)
			}
		}
		if got := analysisOutcome(a); got != tc.want {
			t.Errorf("%v got %s", tc, got)
		}
	}
	var a engine.Analysis
	if err := json.Unmarshal([]byte(`{"status":"partial","findings":[{"id":"sast:analysis-incomplete"}]}`), &a); err != nil {
		t.Fatal(err)
	}
	if analysisOutcome(a) != "incomplete" {
		t.Fatal("missing marker")
	}
}

func TestAnalysisFailureOutput(t *testing.T) {
	t.Setenv(engine.EnvPath, filepath.Join(t.TempDir(), "missing"))
	path := filepath.Join(t.TempDir(), "analysis.json")
	if err := os.WriteFile(path, []byte(`{"status":"finished"}`), 0600); err != nil {
		t.Fatal(err)
	}
	root := NewRoot("test", "none", "unknown")
	root.SetArgs([]string{"sast", t.TempDir(), "--analysis-output", path})
	if root.Execute() == nil {
		t.Fatal("expected engine error")
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(data)) != `{"status":"failed","outcome":"failed"}` {
		t.Fatalf("%s %v", data, err)
	}
}

func TestAnalysisOutputErrorKeepsStdout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture")
	}
	fake := filepath.Join(t.TempDir(), "engine")
	script := `#!/bin/sh
cat >/dev/null
echo '{"status":"finished","discovered_files":0,"coverage":{"files":[]},"progress":{"work":{},"source_files_processed":0},"stage_us":{},"parser_bytes":0,"findings":[]}'
`
	if err := os.WriteFile(fake, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv(engine.EnvPath, fake)
	root := NewRoot("test", "none", "unknown")
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetArgs([]string{"sast", t.TempDir(), "--format", "json", "--analysis-output", t.TempDir()})
	if root.Execute() == nil || !json.Valid(buf.Bytes()) {
		t.Fatalf("expected report before write error, got %s", buf.String())
	}
}
