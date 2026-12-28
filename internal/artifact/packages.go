package artifact

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/lafke/lafke/internal/finding"
)

// gemSpec is the file name RubyGems gives an installed gem: name-version.gemspec,
// with a platform after the version for a native gem.
var gemSpec = regexp.MustCompile(`^(.+?)-(\d+(?:\.\w+)*)(?:-[a-z0-9_]+(?:-[a-z0-9_]+)*)?\.gemspec$`)

// metadataKind names the package metadata a path holds, or "".
func metadataKind(name string) string {
	// The manifest at the top of a NuGet package describes the package itself.
	if i := strings.LastIndex(name, "!/"); i >= 0 && strings.EqualFold(path.Ext(name[:i]), ".nupkg") &&
		path.Dir(name[i+2:]) == "." && strings.EqualFold(path.Ext(name), ".nuspec") {
		return "nuspec"
	}
	// An archive entry is named "archive!/inner"; only the inner path matters.
	if i := strings.LastIndex(name, "!/"); i >= 0 {
		name = name[i+2:]
	}
	base, dir := path.Base(name), path.Dir(name)
	parent := path.Base(dir)
	switch {
	case base == "METADATA" && strings.HasSuffix(parent, ".dist-info"),
		base == "PKG-INFO" && strings.HasSuffix(parent, ".egg-info"),
		strings.HasSuffix(base, ".egg-info") && parent == "site-packages":
		return "python"
	case base == "package.json":
		// Only an installed dependency: node_modules/name or node_modules/@scope/name.
		up := path.Dir(dir)
		if path.Base(up) == "node_modules" || strings.HasPrefix(path.Base(up), "@") && path.Base(path.Dir(up)) == "node_modules" {
			return "npm"
		}
	case base == "pom.properties" && strings.Contains(name, "META-INF/maven/"):
		return "maven"
	case strings.HasSuffix(base, ".deps.json"):
		return "dotnet"
	case strings.HasSuffix(base, ".gemspec") && parent == "specifications" || strings.HasSuffix(base, ".gemspec") && path.Base(path.Dir(dir)) == "specifications":
		return "gem"
	case base == "installed.json" && parent == "composer":
		return "composer"
	}
	return ""
}

func (s *Scanner) metadata(kind, name string, raw []byte) {
	switch kind {
	case "python":
		s.python(name, raw)
	case "npm":
		s.packageJSON(name, raw, "installed package.json")
	case "maven":
		p := map[string]string{}
		for line := range strings.Lines(string(raw)) {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && !strings.HasPrefix(k, "#") {
				p[k] = v
			}
		}
		if p["groupId"] == "" || p["artifactId"] == "" {
			s.failed("pom.properties names no coordinates", name)
			return
		}
		s.library("maven", p["groupId"]+":"+p["artifactId"], p["version"], name, "Maven pom.properties", "")
	case "dotnet":
		var doc struct {
			Libraries map[string]struct {
				Type string `json:"type"`
			} `json:"libraries"`
		}
		if json.Unmarshal(raw, &doc) != nil {
			s.failed("unreadable .deps.json", name)
			return
		}
		for key, lib := range doc.Libraries {
			id, version, ok := strings.Cut(key, "/")
			if ok && lib.Type == "package" {
				s.library("nuget", id, version, name, ".NET dependency manifest", "")
			}
		}
	case "nuspec":
		var doc struct {
			ID      string `xml:"metadata>id"`
			Version string `xml:"metadata>version"`
			License struct {
				Type  string `xml:"type,attr"`
				Value string `xml:",chardata"`
			} `xml:"metadata>license"`
		}
		if xml.Unmarshal(raw, &doc) != nil || doc.ID == "" || doc.Version == "" {
			s.failed("the .nuspec names no package and version", name)
			return
		}
		license := ""
		if doc.License.Type == "expression" {
			license = strings.TrimSpace(doc.License.Value)
		}
		s.library("nuget", strings.TrimSpace(doc.ID), strings.TrimSpace(doc.Version), name, "NuGet package manifest", license)
		s.unchecked("declared dependencies are version ranges, not what a restore resolves to; they are not listed", name)
	case "gem":
		if m := gemSpec.FindStringSubmatch(path.Base(name)); m != nil {
			s.library("gem", m[1], m[2], name, "installed gem specification file name", "")
		}
	case "composer":
		type pkg struct {
			Name    string   `json:"name"`
			Version string   `json:"version"`
			License []string `json:"license"`
		}
		var doc struct {
			Packages []pkg `json:"packages"`
		}
		if json.Unmarshal(raw, &doc) != nil && json.Unmarshal(raw, &doc.Packages) != nil {
			s.failed("unreadable Composer installed.json", name)
			return
		}
		for _, p := range doc.Packages {
			s.library("composer", p.Name, strings.TrimPrefix(p.Version, "v"), name, "Composer installed.json", strings.Join(p.License, " OR "))
		}
	}
}

// python reads the header block of METADATA or PKG-INFO.
func (s *Scanner) python(file string, raw []byte) {
	var name, version, license, classifier string
	lines := bufio.NewScanner(bytes.NewReader(raw))
	lines.Buffer(nil, len(raw)+1)
	for lines.Scan() {
		line := lines.Text()
		if line == "" {
			break
		}
		key, value, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		switch key {
		case "Name":
			name = value
		case "Version":
			version = value
		case "License-Expression":
			license = value
		case "License":
			if license == "" && value != "UNKNOWN" && len(value) < 100 {
				license = value
			}
		case "Classifier":
			if c, ok := strings.CutPrefix(value, "License :: OSI Approved :: "); ok && classifier == "" {
				classifier = c
			}
		}
	}
	if name == "" || version == "" {
		s.failed("Python metadata names no package and version", file)
		return
	}
	if license == "" {
		license = classifier
	}
	s.library("pypi", name, version, file, "Python package metadata", license)
}

func (s *Scanner) packageJSON(file string, raw []byte, evidence string) {
	var doc struct {
		Name    string          `json:"name"`
		Version string          `json:"version"`
		License json.RawMessage `json:"license"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		s.failed("unreadable package.json", file)
		return
	}
	var license string
	_ = json.Unmarshal(doc.License, &license)
	// A package.json without both is configuration, not a package.
	if doc.Version != "" {
		s.library("npm", doc.Name, doc.Version, file, evidence, license)
	}
}

// bomb reports an entry whose size is out of all proportion to what stores it.
func bomb(uncompressed, compressed uint64) bool {
	return uncompressed > 100<<20 && uncompressed/200 > compressed
}

// zip examines the entries of a JAR, wheel or other zip package.
func (s *Scanner) zip(name string, size int64, r io.ReaderAt, depth int) {
	ext := strings.ToLower(path.Ext(name))
	java := ext == ".jar" || ext == ".war" || ext == ".ear"
	kind := map[bool]string{true: "java-archive", false: "package-archive"}[java]
	if depth > s.limits.Depth {
		s.failed("archives are nested deeper than the limit", name)
		return
	}
	z, err := openZip(r, size)
	if errors.Is(err, errDirectory) {
		s.failed("the archive lists more entries than the limit", name)
		return
	}
	if errors.Is(err, zip.ErrInsecurePath) {
		// The names are never used as paths, so the entries can still be read.
		err = nil
	}
	if err != nil {
		s.failed("damaged or truncated archive", name)
		return
	}
	s.record(finding.ArtifactFile{Path: name, Kind: kind}, size, r)
	before, files := len(s.Components), len(s.Files)
	if !java {
		defer func() {
			if len(s.Components) == before && len(s.Files) == files {
				s.unchecked("holds no package metadata or program that lafke reads", name)
			}
		}()
	}
	var manifest map[string]string
	licenses := map[string]string{}
	for _, e := range z.File {
		entry := name + "!/" + e.Name
		if !e.Mode().IsRegular() {
			continue
		}
		if !s.take(entry) {
			return
		}
		lower := strings.ToLower(e.Name)
		nested := strings.HasSuffix(lower, ".jar") || strings.HasSuffix(lower, ".war")
		native := strings.HasSuffix(lower, ".so") || strings.HasSuffix(lower, ".dll") || strings.HasSuffix(lower, ".dylib") || strings.HasSuffix(lower, ".pyd")
		isManifest := java && e.Name == "META-INF/MANIFEST.MF"
		isPOM := java && strings.HasPrefix(e.Name, "META-INF/maven/") && path.Base(e.Name) == "pom.xml"
		// A release archive can hold programs under any name, so outside a JAR the
		// first bytes decide.
		sniff := !java && metadataKind(entry) == "" && !nested && !native
		if java && metadataKind(entry) == "" && !nested && !native && !isManifest && !isPOM {
			continue
		}
		if bomb(e.UncompressedSize64, e.CompressedSize64) {
			s.failed("an entry expands far beyond its size, as a decompression bomb does", entry)
			continue
		}
		rc, err := e.Open()
		if err != nil {
			s.failed("cannot be decompressed (encrypted or an unsupported method)", entry)
			continue
		}
		if sniff {
			s.program(entry, rc, depth)
		} else if isPOM {
			if raw, err := io.ReadAll(io.LimitReader(rc, s.limits.Metadata)); err == nil {
				licenses[path.Dir(entry)] = licenseOfPOM(raw)
			}
		} else if isManifest {
			raw, err := io.ReadAll(io.LimitReader(rc, s.limits.Metadata))
			if err != nil {
				s.failed("damaged or truncated", entry)
			}
			manifest = mainAttributes(raw)
		} else {
			s.buffered(entry, rc, depth+1)
		}
		rc.Close()
	}
	if !java {
		return
	}
	// A JAR built by something other than Maven has no coordinates to match.
	described := false
	for i := before; i < len(s.Components); i++ {
		c := &s.Components[i]
		if strings.HasPrefix(c.Paths[0], name+"!/META-INF/maven/") {
			c.License, described = licenses[path.Dir(c.Paths[0])], true
		}
	}
	// A WAR or EAR with no version of its own is the application that holds libraries.
	if described || ext != ".jar" && manifest["Implementation-Version"] == "" {
		return
	}
	title := manifest["Implementation-Title"]
	if title == "" {
		title = strings.TrimSuffix(path.Base(name), path.Ext(name))
	}
	s.library("jar", title, manifest["Implementation-Version"], name, "JAR manifest, which names no Maven coordinates", manifest["Bundle-License"])
}

// maxDirectory bounds the table of contents of one zip archive. archive/zip holds it
// whole in memory, several times its size, before any entry can be counted.
const maxDirectory = 32 << 20

var errDirectory = errors.New("the zip directory is larger than the limit")

// budget fails reads once more than left bytes were read, until it is lifted.
type budget struct {
	r      io.ReaderAt
	left   int64
	lifted bool
}

func (b *budget) ReadAt(p []byte, off int64) (int, error) {
	if !b.lifted {
		if b.left -= int64(len(p)); b.left < 0 {
			return 0, errDirectory
		}
	}
	return b.r.ReadAt(p, off)
}

// openZip reads the table of contents of a zip archive within maxDirectory.
func openZip(r io.ReaderAt, size int64) (*zip.Reader, error) {
	// The end records are searched for in at most another 100 KB.
	b := &budget{r: r, left: maxDirectory + 128<<10}
	z, err := zip.NewReader(b, size)
	b.lifted = true
	return z, err
}

// mainAttributes reads the first section of a JAR manifest, with its continuations.
func mainAttributes(raw []byte) map[string]string {
	out := map[string]string{}
	key := ""
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimRight(line, "\r\n")
		switch {
		case line == "":
			return out
		case line[0] == ' ' && key != "":
			out[key] += line[1:]
		default:
			if k, v, ok := strings.Cut(line, ": "); ok {
				key, out[k] = k, v
			}
		}
	}
	return out
}

// licenseOfPOM is what a pom.xml declares itself; an inherited license is not in it.
func licenseOfPOM(raw []byte) string {
	var p struct {
		Licenses []string `xml:"licenses>license>name"`
	}
	if xml.Unmarshal(raw, &p) != nil {
		return ""
	}
	return strings.Join(p.Licenses, " OR ")
}

type counting struct {
	r    io.Reader
	n    int64
	max  int64
	over bool
}

func (c *counting) Read(p []byte) (int, error) {
	if c.n >= c.max {
		c.over = true
		return 0, errLimit
	}
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// tarball examines an npm package archive, or another gzipped tar of a package.
func (s *Scanner) tarball(name string, size int64, r io.ReaderAt, depth int) {
	if depth > s.limits.Depth {
		s.failed("archives are nested deeper than the limit", name)
		return
	}
	zr, err := gzip.NewReader(io.NewSectionReader(r, 0, size))
	if err != nil {
		s.failed("damaged or truncated archive", name)
		return
	}
	s.record(finding.ArtifactFile{Path: name, Kind: "package-archive"}, size, r)
	stream := &counting{r: zr, max: max(0, s.limits.Expanded-s.expanded)}
	defer func() { s.expanded += stream.n }()
	tr := tar.NewReader(stream)
	components, files := len(s.Components), len(s.Files)
	defer func() {
		if len(s.Components) == components && len(s.Files) == files {
			s.unchecked("holds no package metadata or program that lafke reads", name)
		}
	}()
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return
		}
		if errors.Is(err, tar.ErrInsecurePath) {
			err = nil
		}
		if err != nil {
			if stream.over {
				s.failed("the decompressed size limit was reached", name)
			} else {
				s.failed("damaged or truncated archive", name)
			}
			return
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		entry := name + "!/" + h.Name
		if !s.take(entry) {
			return
		}
		// The package's own manifest sits one directory down, conventionally package/.
		root := path.Base(h.Name) == "package.json" && strings.Count(path.Clean(h.Name), "/") == 1
		switch {
		case root:
			raw, err := io.ReadAll(io.LimitReader(tr, s.limits.Metadata))
			if err != nil {
				s.failed("damaged or truncated", entry)
				continue
			}
			s.packageJSON(entry, raw, "package archive manifest")
			s.unchecked("declared dependencies are version ranges, not what an install resolves to; they are not listed", entry)
		case metadataKind(entry) != "":
			s.buffered(entry, tr, depth+1)
		default:
			s.program(entry, tr, depth)
		}
	}
}
