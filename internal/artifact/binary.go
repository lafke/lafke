package artifact

import (
	"bytes"
	"compress/zlib"
	"debug/buildinfo"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/json"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/lafke/lafke/internal/finding"
)

// Protection values. Unknown is not the same as absent.
const (
	yes     = "yes"
	no      = "no"
	partial = "partial"
	unknown = "unknown"
)

func flag(b bool) string {
	if b {
		return yes
	}
	return no
}

var rustc = regexp.MustCompile(`rustc version (\d+\.\d+\.\d+[\w.\-]*)`)

// image is what one executable's headers say.
type image struct {
	arch        string
	protections map[string]string
	// program is false for a relocatable object or a debug file, which never runs.
	program bool
	library bool
	// rust is the cargo-auditable dependency section, compressed.
	rust     []byte
	compiler string
}

func (s *Scanner) binary(name string, size int64, r io.ReaderAt, h []byte) {
	section := io.NewSectionReader(r, 0, size)
	var images []image
	var format string
	var err error
	switch {
	case isELF(h):
		format = "elf"
		var img image
		img, err = readELF(section)
		images = []image{img}
	case isPE(h):
		format = "pe"
		var img image
		img, err = readPE(section)
		images = []image{img}
	default:
		format = "mach-o"
		images, err = readMachO(section, h)
	}
	if err != nil {
		// "MZ" also starts DOS stubs and unrelated data.
		if format != "pe" {
			s.failed("damaged or unsupported "+format+" file", name)
		}
		return
	}
	var arches []string
	for _, img := range images {
		arches = append(arches, img.arch)
	}
	file := finding.ArtifactFile{Path: name, Kind: format, Arch: strings.Join(arches, ","), Protections: images[0].protections}
	if len(images) > 1 {
		// A universal file is only as protected as its weakest slice.
		file.Protections = maps.Clone(images[0].protections)
		for _, img := range images[1:] {
			for k, v := range img.protections {
				if v != file.Protections[k] && (v == no || v == unknown && file.Protections[k] == yes) {
					file.Protections[k] = v
				}
			}
		}
	}

	isGo := false
	if info, err := buildinfo.Read(r); err == nil {
		isGo = true
		file.Toolchain = info.GoVersion
		file.Build = map[string]string{}
		for _, kv := range info.Settings {
			if slices.Contains([]string{"vcs", "vcs.revision", "vcs.time", "vcs.modified", "CGO_ENABLED", "GOOS", "GOARCH", "-trimpath", "-buildmode"}, kv.Key) {
				file.Build[kv.Key] = kv.Value
			}
		}
		if v := goRelease(info.GoVersion); v != "" {
			s.library("golang", "stdlib", "v"+v, name, "Go build information: toolchain", "BSD-3-Clause")
		} else {
			s.unchecked("built with a development Go toolchain, so its standard library version is unknown", name)
		}
		modules := info.Deps
		if info.Main.Path != "" && info.Main.Version != "" && info.Main.Version != "(devel)" {
			modules = append(modules, &info.Main)
		}
		for _, m := range modules {
			for m.Replace != nil {
				m = m.Replace
			}
			version := m.Version
			if version == "" || version == "(devel)" {
				s.unchecked("a Go module is replaced by a local directory and has no version", name+" ("+m.Path+")")
				continue
			}
			s.library("golang", m.Path, version, name, "Go build information: module list", "")
		}
	}

	rust := false
	for _, img := range images {
		if img.compiler != "" && file.Toolchain == "" {
			file.Toolchain = img.compiler
		}
		if img.rust == nil {
			continue
		}
		rust = true
		if !s.cargoAuditable(name, img.rust) {
			s.failed("the embedded Rust dependency list is damaged", name)
		}
		break
	}
	if s.Installed && !isGo && !rust {
		return
	}
	if !isGo && !rust {
		s.unchecked("no dependency list is embedded in the binary, so what it was built from is unknown", name)
	}

	if isGo {
		// These describe C toolchain mitigations, which the Go linker does not use.
		for _, k := range []string{"relro", "stackCanary", "fortify"} {
			delete(file.Protections, k)
		}
	}
	s.record(file, size, r)
	if images[0].program && !s.Installed {
		s.hardening(name, format, file.Protections, images[0].library)
	}
}

var goReleaseVersion = regexp.MustCompile(`^go(\d+\.\d+)(\.\d+)?(?:(rc|beta)(\d+))?(?:[ -]X:\S+)?$`)

// goRelease writes a Go version the way Go's advisories do, or "" for a toolchain
// that is not a release.
func goRelease(v string) string {
	m := goReleaseVersion.FindStringSubmatch(v)
	if m == nil {
		return ""
	}
	patch := m[2]
	if patch == "" {
		patch = ".0"
	}
	if m[3] != "" {
		return m[1] + patch + "-" + m[3] + "." + m[4]
	}
	return m[1] + patch
}

func (s *Scanner) cargoAuditable(name string, section []byte) bool {
	z, err := zlib.NewReader(bytes.NewReader(section))
	if err != nil {
		return false
	}
	var doc struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Source  string `json:"source"`
			Kind    string `json:"kind"`
			Root    bool   `json:"root"`
		} `json:"packages"`
	}
	if json.NewDecoder(io.LimitReader(z, s.limits.Metadata)).Decode(&doc) != nil {
		return false
	}
	for _, p := range doc.Packages {
		// Build dependencies run at build time and are not in the program.
		if p.Kind == "build" || p.Root {
			continue
		}
		evidence := "cargo-auditable dependency list"
		if p.Source != "" && p.Source != "crates.io" && p.Source != "registry" {
			evidence += " (from " + p.Source + ", not crates.io)"
		}
		s.library("cargo", p.Name, p.Version, name, evidence, "")
	}
	return true
}

// sectionData reads a section of bounded size.
func sectionData(r io.ReaderAt, offset, size uint64) []byte {
	if size > 8<<20 {
		return nil
	}
	b := make([]byte, size)
	if _, err := r.ReadAt(b, int64(offset)); err != nil {
		return nil
	}
	return b
}

func readELF(r io.ReaderAt) (img image, err error) {
	f, err := elf.NewFile(r)
	if err != nil {
		return img, err
	}
	img.arch = strings.ToLower(strings.TrimPrefix(f.Machine.String(), "EM_"))
	img.program = f.Type == elf.ET_EXEC || f.Type == elf.ET_DYN
	interpreter, stack, relro := false, unknown, false
	for _, p := range f.Progs {
		switch p.Type {
		case elf.PT_INTERP:
			interpreter = true
		case elf.PT_GNU_STACK:
			stack = flag(p.Flags&elf.PF_X == 0)
		case elf.PT_GNU_RELRO:
			relro = true
		}
	}
	dynamic := func(tag elf.DynTag) (uint64, bool) {
		v, err := f.DynValue(tag)
		if err != nil || len(v) == 0 {
			return 0, false
		}
		return v[0], true
	}
	flags, _ := dynamic(elf.DT_FLAGS)
	flags1, _ := dynamic(elf.DT_FLAGS_1)
	_, bindNow := dynamic(elf.DT_BIND_NOW)
	bindNow = bindNow || flags&uint64(elf.DF_BIND_NOW) != 0 || flags1&uint64(elf.DF_1_NOW) != 0
	pie := f.Type == elf.ET_DYN && (interpreter || flags1&uint64(elf.DF_1_PIE) != 0)
	img.library = f.Type == elf.ET_DYN && !pie
	img.protections = map[string]string{"nx": stack}
	if !img.library {
		img.protections["pie"] = flag(pie)
	}
	switch {
	case relro && bindNow:
		img.protections["relro"] = yes
	case relro:
		img.protections["relro"] = partial
	default:
		img.protections["relro"] = no
	}

	var names []string
	symbols, errS := f.Symbols()
	imported, errD := f.DynamicSymbols()
	for _, sym := range append(symbols, imported...) {
		names = append(names, sym.Name)
	}
	// A stripped static binary has no symbols to look in.
	canary, fortify := unknown, unknown
	if errS == nil || errD == nil {
		canary = flag(slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, "__stack_chk_") }))
		fortify = flag(slices.ContainsFunc(names, func(n string) bool {
			return strings.HasPrefix(n, "__") && strings.HasSuffix(n, "_chk") && n != "__stack_chk"
		}))
	}
	img.protections["stackCanary"], img.protections["fortify"] = canary, fortify
	if rpath, _ := f.DynString(elf.DT_RPATH); len(rpath) > 0 {
		img.protections["rpath"] = strings.Join(rpath, ":")
	}
	if rpath, _ := f.DynString(elf.DT_RUNPATH); len(rpath) > 0 {
		img.protections["runpath"] = strings.Join(rpath, ":")
	}
	if sec := f.Section(".dep-v0"); sec != nil {
		img.rust = sectionData(r, sec.Offset, sec.FileSize)
	}
	if sec := f.Section(".comment"); sec != nil {
		if m := rustc.FindSubmatch(sectionData(r, sec.Offset, sec.FileSize)); m != nil {
			img.compiler = "rustc " + string(m[1])
		}
	}
	return img, nil
}

func readPE(r io.ReaderAt) (img image, err error) {
	f, err := pe.NewFile(r)
	if err != nil {
		return img, err
	}
	arch := map[uint16]string{0x8664: "x86_64", 0xaa64: "aarch64", 0x14c: "386", 0x1c4: "arm"}[f.Machine]
	if arch == "" {
		arch = unknown
	}
	img.arch = arch
	img.program = f.Characteristics&0x0002 != 0 // IMAGE_FILE_EXECUTABLE_IMAGE
	img.library = f.Characteristics&0x2000 != 0 // IMAGE_FILE_DLL
	var characteristics uint16
	signed := false
	const security = 4 // IMAGE_DIRECTORY_ENTRY_SECURITY
	switch o := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		characteristics, signed = o.DllCharacteristics, o.DataDirectory[security].Size > 0
	case *pe.OptionalHeader64:
		characteristics, signed = o.DllCharacteristics, o.DataDirectory[security].Size > 0
	}
	// Without relocations Windows cannot move the image, whatever it declares.
	relocations := f.Characteristics&0x0001 == 0
	img.protections = map[string]string{
		"aslr":             flag(characteristics&0x0040 != 0 && relocations),
		"nx":               flag(characteristics&0x0100 != 0),
		"controlFlowGuard": flag(characteristics&0x4000 != 0),
		"signed":           flag(signed),
	}
	if arch == "x86_64" || arch == "aarch64" {
		img.protections["highEntropyVA"] = flag(characteristics&0x0020 != 0)
	}
	if sec := f.Section(".dep-v0"); sec != nil {
		img.rust = sectionData(r, uint64(sec.Offset), uint64(min(sec.Size, sec.VirtualSize)))
	}
	return img, nil
}

func machoImage(f *macho.File, r io.ReaderAt) image {
	img := image{arch: strings.ToLower(strings.TrimPrefix(f.Cpu.String(), "Cpu"))}
	img.program = f.Type == macho.TypeExec || f.Type == macho.TypeDylib || f.Type == macho.TypeBundle
	img.library = f.Type != macho.TypeExec
	signed := false
	for _, l := range f.Loads {
		raw := l.Raw()
		// LC_CODE_SIGNATURE
		if len(raw) >= 4 && f.ByteOrder.Uint32(raw) == 0x1d {
			signed = true
		}
	}
	img.protections = map[string]string{
		"nx":     flag(f.Flags&0x20000 == 0), // MH_ALLOW_STACK_EXECUTION
		"signed": flag(signed),
	}
	if !img.library {
		img.protections["pie"] = flag(f.Flags&0x200000 != 0) // MH_PIE
	}
	if f.Symtab != nil {
		img.protections["stackCanary"] = flag(slices.ContainsFunc(f.Symtab.Syms, func(s macho.Symbol) bool {
			return strings.HasPrefix(s.Name, "___stack_chk_")
		}))
	}
	if sec := f.Section("rust_dep_v0"); sec != nil {
		img.rust = sectionData(r, uint64(sec.Offset), sec.Size)
	} else if sec := f.Section(".dep-v0"); sec != nil {
		img.rust = sectionData(r, uint64(sec.Offset), sec.Size)
	}
	return img
}

func readMachO(r io.ReaderAt, h []byte) ([]image, error) {
	if string(h[:4]) != "\xca\xfe\xba\xbe" {
		f, err := macho.NewFile(r)
		if err != nil {
			return nil, err
		}
		return []image{machoImage(f, r)}, nil
	}
	fat, err := macho.NewFatFile(r)
	if err != nil {
		return nil, err
	}
	var out []image
	for _, a := range fat.Arches {
		out = append(out, machoImage(a.File, io.NewSectionReader(r, int64(a.Offset), int64(a.Size))))
	}
	return out, nil
}

// hardening reports protections the file itself does not ask for. Whether the running
// system enforces the others, or adds any, is not something a file can say.
func (s *Scanner) hardening(name, format string, p map[string]string, library bool) {
	report := func(id string, severity finding.Severity, title, remediation string) {
		s.Findings = append(s.Findings, finding.Finding{
			ID: "artifact:hardening:" + id, Severity: severity, Title: title, Subject: "file:" + name,
			Detail:      "read from the " + format + " headers; what the system running it enforces was not checked",
			Remediation: remediation,
		})
	}
	if p["nx"] == no {
		report("executable-stack", finding.SeverityMedium, "Binary asks for an executable stack or heap", "Link with a non-executable stack.")
	}
	if p["pie"] == no {
		report("no-pie", finding.SeverityLow, "Binary is not position independent", "Build it as a position independent executable.")
	}
	if p["aslr"] == no {
		report("no-aslr", finding.SeverityMedium, "Binary opts out of address space layout randomization", "Link with /DYNAMICBASE and keep relocations.")
	}
	if p["highEntropyVA"] == no && p["aslr"] == yes {
		report("no-high-entropy", finding.SeverityLow, "Binary does not use high entropy randomization", "Link with /HIGHENTROPYVA.")
	}
	if p["relro"] == no && !library {
		report("no-relro", finding.SeverityLow, "Binary leaves relocations writable", "Link with -z relro -z now.")
	}
	if format == "elf" && p["stackCanary"] == no && !library {
		report("no-stack-canary", finding.SeverityInfo, "No stack protector was observed", "Compile with -fstack-protector-strong.")
	}
}
