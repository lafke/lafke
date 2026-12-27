package finding

import (
	"fmt"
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
}

func (s Scan) describe() string {
	p := s.Platform
	return strings.Join(strings.Fields(p.OS+" "+p.Version+" "+p.Arch), " ")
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
