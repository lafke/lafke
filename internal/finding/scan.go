package finding

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Scan describes how much of a host was examined. It is what keeps a report with no
// vulnerabilities apart from a scan that could not look.
type Scan struct {
	// Status is complete, partial (something is not supported) or failed (something
	// that should have been checked could not be).
	Status     string       `json:"status"`
	Platform   Platform     `json:"platform"`
	Components int          `json:"components"`
	Checks     []Check      `json:"checks"`
	Data       []DataSource `json:"data"`
	// Files are the built files an artifact analysis read.
	Files []ArtifactFile `json:"files,omitempty"`
	// Runtime is set when running processes were inspected.
	Runtime *Runtime `json:"runtime,omitempty"`
}

// ArtifactFile is one built file that was analyzed. Protections are what the file
// asks for, not what the system running it enforces.
type ArtifactFile struct {
	Path        string            `json:"path"`
	Kind        string            `json:"kind"`
	SHA256      string            `json:"sha256,omitempty"`
	Size        int64             `json:"size"`
	Arch        string            `json:"arch,omitempty"`
	Toolchain   string            `json:"toolchain,omitempty"`
	Protections map[string]string `json:"protections,omitempty"`
	Build       map[string]string `json:"build,omitempty"`
}

// Platform is the inspected system. It carries no host name or user name.
type Platform struct {
	OS        string `json:"os"`
	Name      string `json:"name,omitempty"`
	Version   string `json:"version,omitempty"`
	Build     string `json:"build,omitempty"`
	Kernel    string `json:"kernel,omitempty"`
	Arch      string `json:"arch"`
	Container bool   `json:"container,omitempty"`
}

// Check records whether one part of a scan ran: complete, unchecked or failed.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// DataSource is a vulnerability dataset a scan read.
type DataSource struct {
	ID        string `json:"id"`
	URL       string `json:"url"`
	FetchedAt string `json:"fetchedAt"`
	Coverage  string `json:"coverage,omitempty"`
	// License and Attribution are what the publisher's terms ask to be kept with the data.
	License     string `json:"license,omitempty"`
	Attribution string `json:"attribution,omitempty"`
}

func (s Scan) describe() string {
	p := s.Platform
	return strings.Join(strings.Fields(p.OS+" "+p.Version+" "+p.Arch), " ")
}

func (f ArtifactFile) describe() string {
	parts := []string{strings.Join(strings.Fields(f.Kind+" "+f.Arch+" "+f.Toolchain), " ")}
	for _, name := range slices.Sorted(maps.Keys(f.Protections)) {
		parts = append(parts, name+"="+f.Protections[name])
	}
	if f.SHA256 != "" {
		parts = append(parts, "sha256:"+f.SHA256)
	}
	return strings.Join(parts, ", ")
}

func (a Advisory) risk() string {
	var parts []string
	if a.CVSS > 0 {
		parts = append(parts, fmt.Sprintf("CVSS %.1f", a.CVSS))
	}
	if a.EPSS != nil {
		parts = append(parts, fmt.Sprintf("EPSS %.3f", *a.EPSS))
	}
	if a.KEV != nil && *a.KEV {
		parts = append(parts, "in CISA KEV")
	}
	return strings.Join(parts, ", ")
}
