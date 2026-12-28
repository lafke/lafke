package vex

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/lafke/lafke/internal/finding"
)

// Statement statuses, in OpenVEX terms.
const (
	StatusNotAffected        = "not_affected"
	StatusAffected           = "affected"
	StatusFixed              = "fixed"
	StatusUnderInvestigation = "under_investigation"
)

const maxDocument = 32 << 20

// Claim is one statement of a received VEX document.
type Claim struct {
	Vulnerabilities []string
	Products        []string
	Status          string
	Justification   string
	Detail          string
	Time            time.Time
}

// Received is a VEX document somebody else wrote.
type Received struct {
	Name   string
	Author string
	Claims []Claim
}

var openVEXJustifications = []string{"component_not_present", "vulnerable_code_not_present",
	"vulnerable_code_not_in_execute_path", "vulnerable_code_cannot_be_controlled_by_adversary",
	"inline_mitigations_already_exist"}

var cdxStates = map[string]string{
	"not_affected": StatusNotAffected, "false_positive": StatusNotAffected,
	"resolved": StatusFixed, "resolved_with_pedigree": StatusFixed,
	"exploitable": StatusAffected, "in_triage": StatusUnderInvestigation,
}

// Read parses an OpenVEX or CycloneDX VEX document. name identifies it in reports.
func Read(name string, r io.Reader) (Received, error) {
	out := Received{Name: name}
	raw, err := io.ReadAll(io.LimitReader(r, maxDocument+1))
	if err != nil {
		return out, err
	}
	if len(raw) > maxDocument {
		return out, errors.New("VEX document is too large")
	}
	var doc struct {
		Context    string `json:"@context"`
		Author     string `json:"author"`
		Timestamp  string `json:"timestamp"`
		Statements []struct {
			Vulnerability struct {
				Name    string   `json:"name"`
				Aliases []string `json:"aliases"`
			} `json:"vulnerability"`
			Products []struct {
				ID          string            `json:"@id"`
				Identifiers map[string]string `json:"identifiers"`
				Subcomp     []json.RawMessage `json:"subcomponents"`
			} `json:"products"`
			Status          string `json:"status"`
			Justification   string `json:"justification"`
			ImpactStatement string `json:"impact_statement"`
			ActionStatement string `json:"action_statement"`
			Timestamp       string `json:"timestamp"`
		} `json:"statements"`

		BOMFormat string `json:"bomFormat"`
		Metadata  struct {
			Timestamp string `json:"timestamp"`
			Authors   []struct {
				Name string `json:"name"`
			} `json:"authors"`
		} `json:"metadata"`
		Vulnerabilities []struct {
			ID         string `json:"id"`
			References []struct {
				ID string `json:"id"`
			} `json:"references"`
			Analysis struct {
				State         string `json:"state"`
				Justification string `json:"justification"`
				Detail        string `json:"detail"`
			} `json:"analysis"`
			Affects []struct {
				Ref string `json:"ref"`
			} `json:"affects"`
		} `json:"vulnerabilities"`
		Components []struct {
			BOMRef string `json:"bom-ref"`
			PURL   string `json:"purl"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return out, fmt.Errorf("not a VEX document: %w", err)
	}
	stamp := func(values ...string) time.Time {
		for _, v := range values {
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				return t
			}
		}
		return time.Time{}
	}
	switch {
	case strings.HasPrefix(doc.Context, "https://openvex.dev/ns"):
		out.Author = doc.Author
		for _, s := range doc.Statements {
			c := Claim{Status: s.Status, Justification: s.Justification, Detail: s.ImpactStatement,
				Time:            stamp(s.Timestamp, doc.Timestamp),
				Vulnerabilities: append([]string{s.Vulnerability.Name}, s.Vulnerability.Aliases...)}
			if c.Detail == "" {
				c.Detail = s.ActionStatement
			}
			for _, p := range s.Products {
				// A statement about something inside a product is about that product
				// only, which a scan of installed components cannot establish.
				if len(p.Subcomp) > 0 {
					continue
				}
				if purl := p.Identifiers["purl"]; purl != "" {
					c.Products = append(c.Products, purl)
				} else {
					c.Products = append(c.Products, p.ID)
				}
			}
			out.Claims = append(out.Claims, c)
		}
	case doc.BOMFormat == "CycloneDX":
		if len(doc.Metadata.Authors) > 0 {
			out.Author = doc.Metadata.Authors[0].Name
		}
		refs := map[string]string{}
		for _, c := range doc.Components {
			refs[c.BOMRef] = c.PURL
		}
		for _, v := range doc.Vulnerabilities {
			c := Claim{Status: cdxStates[v.Analysis.State], Justification: v.Analysis.Justification, Detail: v.Analysis.Detail,
				Time: stamp(doc.Metadata.Timestamp), Vulnerabilities: []string{v.ID}}
			for _, r := range v.References {
				c.Vulnerabilities = append(c.Vulnerabilities, r.ID)
			}
			for _, a := range v.Affects {
				if purl := refs[a.Ref]; purl != "" {
					c.Products = append(c.Products, purl)
				} else {
					c.Products = append(c.Products, a.Ref)
				}
			}
			out.Claims = append(out.Claims, c)
		}
	default:
		return out, errors.New("not an OpenVEX or CycloneDX document")
	}
	return out, nil
}

type purl struct {
	path, version string
	qualifiers    url.Values
}

func parsePURL(s string) (purl, bool) {
	rest, ok := strings.CutPrefix(s, "pkg:")
	if !ok {
		return purl{}, false
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, query, _ := strings.Cut(rest, "?")
	var p purl
	if at := strings.LastIndex(rest, "@"); at > strings.LastIndex(rest, "/") {
		rest, p.version = rest[:at], rest[at+1:]
	}
	var err1, err2, err3 error
	p.path, err1 = url.PathUnescape(rest)
	p.version, err2 = url.PathUnescape(p.version)
	p.qualifiers, err3 = url.ParseQuery(strings.ReplaceAll(query, "+", "%2B"))
	return p, err1 == nil && err2 == nil && err3 == nil && p.path != ""
}

// covers reports whether a statement about product is about the installed package:
// the same type, namespace, name and exact version, and no qualifier that differs.
func covers(product, installed string) bool {
	s, ok1 := parsePURL(product)
	c, ok2 := parsePURL(installed)
	if !ok1 || !ok2 || s.version == "" || s.path != c.path || s.version != c.version {
		return false
	}
	for name := range s.qualifiers {
		if s.qualifiers.Get(name) != c.qualifiers.Get(name) {
			return false
		}
	}
	return true
}

// Apply records on each finding what a trusted author states about it. packages
// lists the package URLs behind a finding. A finding is suppressed, never removed,
// and only when every one of those packages is stated not_affected or fixed by
// version, with a reason for not_affected. The newest statement wins; statements
// of the same age that disagree leave the finding open.
//
// Signatures are not checked: the author is what the document says, so only
// documents obtained from that author should be given.
func Apply(report finding.Report, packages func(finding.Finding) []string, documents []Received, trusted []string) finding.Report {
	out := report
	out.Findings = slices.Clone(report.Findings)
	for i := range out.Findings {
		f := &out.Findings[i]
		if f.Advisory == nil {
			continue
		}
		installed := packages(*f)
		var statements []*finding.VEX
		var newest []time.Time
		suppressible := len(installed) > 0
		for _, product := range installed {
			var best *finding.VEX
			var at time.Time
			for _, d := range documents {
				for _, c := range d.Claims {
					if !slices.ContainsFunc(c.Vulnerabilities, func(id string) bool { return id != "" && slices.Contains(f.Advisory.IDs, id) }) ||
						!slices.ContainsFunc(c.Products, func(p string) bool { return covers(p, product) }) {
						continue
					}
					v := &finding.VEX{Status: c.Status, Author: d.Author, Justification: c.Justification, Statement: c.Detail, Document: d.Name}
					switch {
					case !slices.Contains(trusted, d.Author):
						v.Note = "not applied: the author is not one of --vex-author"
					case !slices.Contains([]string{StatusNotAffected, StatusAffected, StatusFixed, StatusUnderInvestigation}, c.Status):
						v.Note = "not applied: unknown status"
					case c.Status == StatusNotAffected && c.Detail == "" && !slices.Contains(openVEXJustifications, c.Justification) && c.Justification == "":
						v.Note = "not applied: not_affected without a justification"
					}
					trust := v.Note == ""
					switch {
					case best == nil, trust && best.Note != "", trust && c.Time.After(at):
						best, at = v, c.Time
					case trust && c.Time.Equal(at) && c.Status != best.Status:
						best.Note = "not applied: trusted statements of the same date disagree"
					}
				}
			}
			if best == nil {
				suppressible = false
				continue
			}
			if best.Note != "" || best.Status != StatusNotAffected && best.Status != StatusFixed {
				suppressible = false
			}
			statements, newest = append(statements, best), append(newest, at)
		}
		if len(statements) == 0 {
			continue
		}
		// Report the statement that keeps the finding open, if any does.
		chosen := statements[0]
		for _, s := range statements {
			if s.Note != "" || s.Status == StatusAffected || s.Status == StatusUnderInvestigation {
				chosen = s
				break
			}
		}
		v := *chosen
		if len(statements) < len(installed) && v.Note == "" {
			v.Note = "not applied: not every installed package behind this finding is covered"
		}
		f.VEX = &v
		if suppressible && f.Suppressed == nil {
			reason := v.Status
			if why := strings.TrimSpace(v.Justification + " " + v.Statement); why != "" {
				reason += ": " + why
			}
			f.Suppressed = &finding.Suppression{Reason: reason, Approver: v.Author, VEX: v.Document}
		}
	}
	return out
}
