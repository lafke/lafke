package finding

import "strings"

// Check states. A check that failed should have run and did not; an unchecked part is
// one lafke does not support. Neither may be read as "nothing found".
const (
	CheckComplete  = "complete"
	CheckUnchecked = "unchecked"
	CheckFailed    = "failed"
)

// ScanStatus summarizes checks as complete, partial or failed.
func ScanStatus(checks []Check) string {
	status := CheckComplete
	for _, c := range checks {
		switch c.Status {
		case CheckFailed:
			return CheckFailed
		case CheckUnchecked:
			status = "partial"
		}
	}
	return status
}

// Gaps turns checks that did not complete into findings, so every output format shows
// them and none can read as a clean result. The IDs are prefix:unchecked and
// prefix:scan-incomplete.
func Gaps(prefix string, checks []Check) []Finding {
	details := map[string][]string{}
	failed := map[string]bool{}
	var names []string
	for _, c := range checks {
		if c.Status == CheckComplete {
			continue
		}
		if details[c.Name] == nil {
			names = append(names, c.Name)
		}
		details[c.Name] = append(details[c.Name], c.Detail)
		failed[c.Name] = failed[c.Name] || c.Status == CheckFailed
	}
	var out []Finding
	for _, name := range names {
		f := Finding{ID: prefix + ":unchecked", Severity: SeverityInfo, Title: "Not checked",
			Subject: prefix + ":check:" + name, Detail: strings.Join(details[name], "; ")}
		if failed[name] {
			f.ID, f.Severity, f.Title = prefix+":scan-incomplete", SeverityHigh, "A check could not complete"
			f.Remediation = "Fix the cause and scan again. Until then the result for this part is unknown, not clean."
		}
		out = append(out, f)
	}
	return out
}
