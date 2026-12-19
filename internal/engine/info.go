package engine

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
)

// Info separates local observations from the engine's own build claims.
type Info struct {
	Path     string `json:"path"`
	SHA256   string `json:"sha256"`
	Protocol int    `json:"protocol"`
	Version  string `json:"version"`
	Build    *Build `json:"build"`
}

type Build struct {
	Revision         *string `json:"revision"`
	Dirty            *bool   `json:"dirty"`
	OS               string  `json:"os"`
	Arch             string  `json:"arch"`
	Profile          string  `json:"profile"`
	Research         *bool   `json:"research"`
	RulepackTool     *bool   `json:"rulepack_tool"`
	ReleaseRulepacks *bool   `json:"release_rulepacks"`
}

var fullRevision = regexp.MustCompile("^[0-9a-f]{40}([0-9a-f]{24})?$")

// Inspect probes the selected executable without requiring analysis compatibility.
func Inspect() (Info, error) {
	path, err := Locate()
	if err != nil {
		return Info{}, err
	}
	path, err = exec.LookPath(path)
	if err != nil {
		return Info{}, err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return Info{}, err
	}
	digest, err := binaryDigest(path)
	if err != nil {
		return Info{}, err
	}
	raw, err := exec.Command(path, "version").Output()
	if err != nil {
		return Info{}, fmt.Errorf("run engine: %w", err)
	}
	var v Info
	if err = json.Unmarshal(raw, &v); err != nil {
		return Info{}, fmt.Errorf("invalid engine response: %w", err)
	}
	if v.Protocol <= 0 || v.Version == "" {
		return Info{}, fmt.Errorf("missing engine version or protocol")
	}
	if b := v.Build; b != nil && b.Revision != nil && !fullRevision.MatchString(*b.Revision) {
		return Info{}, fmt.Errorf("invalid engine revision")
	}
	after, err := binaryDigest(path)
	if err != nil {
		return Info{}, err
	}
	if digest != after {
		return Info{}, fmt.Errorf("engine changed during inspection")
	}
	v.Path, v.SHA256 = path, digest
	return v, nil
}

func binaryDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
