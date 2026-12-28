// Package advisory downloads vulnerability data from vendors, keeps it on disk, and
// reads it back. Updating and scanning are separate: only an update uses the network,
// and nothing about the host is sent with it beyond which public feed is asked for.
package advisory

import "time"

// Schema is bumped when a stored dataset can no longer be read by older code.
const Schema = 1

// parserRevision is bumped when the same input is read into different records, so that
// an unchanged source is read again.
const parserRevision = 1

// Record statuses.
const (
	// Fixed: versions before Fixed are affected.
	Fixed = "fixed"
	// Open: affected and the vendor has released no fix.
	Open = "open"
	// Unknown: the vendor has not determined whether the package is affected.
	Unknown = "unknown"
	// Investigating: the vendor has said it is still determining it.
	Investigating = "under_investigation"
	// Potential: another vendor's data suggests it, and this one has not said.
	Potential = "potential"
)

// Record says that versions of one package are affected by one vulnerability.
type Record struct {
	Package string   `json:"p"`
	ID      string   `json:"id"`
	Aliases []string `json:"al,omitempty"`
	// Introduced is the first affected version; empty means every earlier one.
	Introduced string `json:"in,omitempty"`
	// Fixed is the first version that is not affected.
	Fixed string `json:"fx,omitempty"`
	// LastAffected is the newest affected version when no fixed version is named.
	LastAffected string `json:"la,omitempty"`
	Status       string `json:"st"`
	// Severity is the vendor's own rating: critical, high, medium, low or
	// negligible; empty when it gives none.
	Severity string  `json:"sv,omitempty"`
	CVSS     float64 `json:"cv,omitempty"`
	Vector   string  `json:"vec,omitempty"`
	Note     string  `json:"n,omitempty"`
	// Published is the day the record was published, YYYY-MM-DD.
	Published string `json:"pub,omitempty"`
	// Default marks a record whose publisher treats unlisted versions as affected.
	Default bool `json:"da,omitempty"`
	// OS limits the record to one operating system family.
	OS string `json:"os,omitempty"`
	// Part is the part of the source the record came from, for one updated in parts.
	Part string `json:"pt,omitempty"`
}

// Score is a CVSS rating of a CVE from NVD, used only to rate a vulnerability another
// source already reported, never to decide what is affected.
type Score struct {
	CVSS   float64 `json:"s"`
	Vector string  `json:"v,omitempty"`
}

// Cycle is one release line of a product and the day its support ends.
type Cycle struct {
	Cycle    string `json:"cycle"`
	Codename string `json:"codename,omitempty"`
	// EOL is YYYY-MM-DD, or empty while no date is announced.
	EOL string `json:"eol,omitempty"`
}

// Release is a vendor security release, listed even when it names no CVE.
type Release struct {
	Version string `json:"version"`
	Date    string `json:"date,omitempty"`
	URL     string `json:"url,omitempty"`
}

// Dataset is one downloaded source.
type Dataset struct {
	Schema    int       `json:"schema"`
	ID        string    `json:"id"`
	URL       string    `json:"url"`
	FetchedAt time.Time `json:"fetchedAt"`
	// Window says what the source does not cover, such as how far back it goes.
	Window string `json:"window,omitempty"`
	// Gaps are parts of the source that could not be read this time.
	Gaps []string `json:"gaps,omitempty"`

	// Parts holds the revision of each part of a source that is updated in parts.
	Parts map[string]string `json:"parts,omitempty"`

	Records  []Record           `json:"records,omitempty"`
	Scores   map[string]Score   `json:"scores,omitempty"`
	EPSS     map[string]float64 `json:"epss,omitempty"`
	KEV      []string           `json:"kev,omitempty"`
	Cycles   map[string][]Cycle `json:"cycles,omitempty"`
	Releases []Release          `json:"releases,omitempty"`

	// out receives the records of a dataset that is written as it is read.
	out *writer
}

// add takes one record of the source being read.
func (d *Dataset) add(r Record) {
	if d.out != nil {
		d.out.record(r)
		return
	}
	d.Records = append(d.Records, r)
}

// others counts the entries that are not records.
func (d Dataset) others() int {
	return len(d.Scores) + len(d.EPSS) + len(d.KEV) + len(d.Cycles) + len(d.Releases)
}

// Len is the number of entries, of whatever kind, the dataset holds.
func (d Dataset) Len() int {
	n := len(d.Records) + d.others()
	if d.out != nil {
		n += d.out.records
	}
	return n
}
