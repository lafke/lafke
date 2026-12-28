package advisory

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Libraries maps a component ecosystem to the name OSV publishes its advisories under.
// Each is a whole dump, so what is installed or shipped is never sent anywhere.
var Libraries = map[string]string{
	"npm": "npm", "pypi": "PyPI", "maven": "Maven", "golang": "Go",
	"cargo": "crates.io", "nuget": "NuGet", "gem": "RubyGems", "composer": "Packagist",
}

// LibraryDataset is the dataset holding one ecosystem's advisories, or "".
func LibraryDataset(ecosystem string) string {
	if Libraries[ecosystem] == "" {
		return ""
	}
	return "osv:" + ecosystem
}

var pypiSeparators = regexp.MustCompile(`[-_.]+`)

// PackageName is the form of a package name advisories and components are compared in.
func PackageName(ecosystem, name string) string {
	switch ecosystem {
	case "pypi":
		return strings.ToLower(pypiSeparators.ReplaceAllString(name, "-"))
	case "nuget", "composer":
		return strings.ToLower(name)
	}
	return name
}

func (f *Fetcher) library(ctx context.Context, d *Dataset, ecosystem string) error {
	dir, ok := Libraries[ecosystem]
	if !ok {
		return fmt.Errorf("unknown ecosystem %q", ecosystem)
	}
	d.URL = osvBucket + dir + "/all.zip"
	return zipped(ctx, f, d.URL, func(name string) bool { return strings.HasSuffix(name, ".json") }, parseOSV, func(r osvRecord) error {
		if r.Withdrawn != "" {
			return nil
		}
		records := r.records(func(eco, _ string) bool { return eco == dir })
		// A malicious package often lists the published versions and no range.
		ranged := map[string]bool{}
		for _, rec := range records {
			ranged[rec.Package] = true
		}
		for _, a := range r.Affected {
			if a.Package.Ecosystem != dir || ranged[a.Package.Name] {
				continue
			}
			var listed []string
			if len(a.Versions) > 0 {
				if err := json.Unmarshal(a.Versions, &listed); err != nil {
					return err
				}
			}
			for _, v := range listed {
				records = append(records, Record{Package: a.Package.Name, ID: r.ID, Aliases: r.Aliases, Introduced: v, LastAffected: v, Status: Open})
			}
		}
		for _, rec := range records {
			rec.Package = PackageName(ecosystem, rec.Package)
			if strings.HasPrefix(r.ID, "MAL-") {
				rec.Severity, rec.Note = "critical", "the package is reported as malicious"
			}
			d.add(rec)
		}
		return nil
	})
}
