package cli_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestEngineInfo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture")
	}
	path := filepath.Join(t.TempDir(), "my engine")
	t.Setenv("LAFKE_ENGINE", path)
	for _, build := range []string{"", `{"revision":"0123456789abcdef0123456789abcdef01234567","dirty":false,"profile":"debug","os":"linux","arch":"aarch64","research":false,"release_rulepacks":false,"rulepack_tool":false}`} {
		field := ""
		if build != "" {
			field = `,"build":` + build
		}
		script := []byte("#!/bin/sh\n[ \"$1\" = version ] || exit 1\necho '{\"protocol\":1,\"version\":\"dev\"" + field + "}'\n")
		if err := os.WriteFile(path, script, 0755); err != nil {
			t.Fatal(err)
		}
		raw := runCLI(t, "engine", "info", "--format", "json")
		var v struct {
			Path, Version, SHA256 string
			Protocol              int
			Build                 json.RawMessage
		}
		if err := json.Unmarshal(raw, &v); err != nil || v.Path != path || v.Version != "dev" || v.Protocol != 1 || v.SHA256 != fmt.Sprintf("%x", sha256.Sum256(script)) {
			t.Fatalf("%s %v", raw, err)
		}
		var want, got any
		if build != "" {
			if err := json.Unmarshal([]byte(build), &want); err != nil {
				t.Fatal(err)
			}
		}
		if err := json.Unmarshal(v.Build, &got); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal(string(raw))
		}
		human := string(runCLI(t, "engine", "info"))
		if !strings.Contains(human, v.SHA256) || !strings.Contains(human, path) {
			t.Fatal(human)
		}
	}
}
