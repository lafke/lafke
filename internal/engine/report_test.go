package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestAnalyzeReport(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script")
	}
	const finished = `{"status":"finished","findings":[],"discovered_files":0,"coverage":{"files":[]},"progress":{"work":{},"source_files_processed":0},"parser_bytes":0,"stage_us":{},"future":42}`
	const unsupported = `echo 'lafke-engine: unknown command "analyze-report"' >&2; exit 1`
	zero := uint64(0)
	for _, tc := range []struct {
		name, script, status string
		limited              bool
	}{
		{"finished", "echo '" + finished + "'", "finished", false},
		{"legacy", unsupported, "legacy", false},
		{"unsupported limit", unsupported, "", true},
		{"crash", "echo 'broken rules' >&2; exit 1", "", false},
		{"malformed", "echo '{'", "", false},
		{"empty", "echo null", "", false},
		{"missing accounting", `echo '{"status":"finished","findings":[]}'`, "", false},
		{"unknown status", "echo '" + strings.Replace(finished, "finished", "invalid", 1) + "'", "", false},
		{"missing stop", "echo '" + strings.Replace(finished, "finished", "stopped", 1) + "'", "", false},
		{"missing findings", "echo '" + strings.Replace(finished, `"findings":[],`, "", 1) + "'", "", false},
		{"invalid finding", "echo '" + strings.Replace(finished, "[]", "[null]", 1) + "'", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			fake := filepath.Join(dir, "engine")
			script := `#!/bin/sh
echo "$1" >> "$0.calls"
cat >> "$0.requests"
if [ "$1" = analyze ]; then echo '[]'; exit 0; fi
` + tc.script + "\n"
			if err := os.WriteFile(fake, []byte(script), 0755); err != nil {
				t.Fatal(err)
			}
			t.Setenv(EnvPath, fake)
			var limits Limits
			if tc.limited {
				limits.MaxProjectWork = &zero
			}
			got, err := AnalyzeReport(dir, Options{AssumeParams: true}, limits)
			if (err != nil) != (tc.status == "") || got.Status != tc.status {
				t.Fatalf("got %v, %v", got, err)
			}
			calls, _ := os.ReadFile(fake + ".calls")
			want := "analyze-report\n"
			if tc.status == "legacy" {
				want += "analyze\n"
			}
			req, _ := os.ReadFile(fake + ".requests")
			if string(calls) != want || strings.Count(string(req), `"assume_params":true`) != strings.Count(want, "\n") || tc.limited != strings.Contains(string(req), `"max_project_work":0`) {
				t.Fatalf("calls %q requests %q", calls, req)
			}
			if tc.status == "finished" && string(got.Raw) != finished {
				t.Fatalf("response changed: %s", got.Raw)
			}
		})
	}
}
