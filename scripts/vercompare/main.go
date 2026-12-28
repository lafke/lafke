// Command vercompare writes the version comparison vectors the matcher is tested
// against. Each ecosystem's own implementation orders the pairs, so it is run by hand,
// with those tools installed, when the generators change:
//
//	go run ./scripts/vercompare -apk <apk> -rpm "rpm" -node-semver <dir> \
//	    -maven <maven-artifact.jar> -java java -ruby ruby -dotnet dotnet -cargo cargo
//
// An ecosystem whose tool is not named is left as it is. The probes of Lua, JavaScript,
// Python, Ruby, C# and Rust are written in those languages because the implementations
// they ask are.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/mod/semver"
)

const perEcosystem = 1000

const out = "internal/host/matcher/testdata/versions"

// invalid marks a pair the implementation refuses to order.
const invalid = "invalid"

type pair struct{ a, b string }

// scheme is how one ecosystem writes versions: a release number followed by any of its
// suffixes, in the order it allows them.
type scheme struct {
	prefix   []string
	numbers  int
	suffixes [][]string
	// edges are forms a generator does not reach, malformed ones among them.
	edges []string
}

var long = strings.Repeat("9", 40)

var schemes = map[string]scheme{
	"deb": {prefix: []string{"", "", "", "0:", "1:", "2:"}, numbers: 4,
		suffixes: [][]string{{"", "a", "+dfsg", "~rc1", "~beta2", "~~", "+git20260101", ".1"}, {"", "-1", "-2", "-10", "-0ubuntu1", "-1~deb12u1", "-1+deb12u2", "-1~bpo12+1", "-1ubuntu5.17"}},
		edges:    []string{"1.0~", "1.0+", "1.0-", "abc", ":1", "1:", "1.0 1", "01.0", "1.00", "1." + long, "9:1.2.3-4-5"}},
	"rpm": {prefix: []string{"", "", "", "0:", "1:", "2:"}, numbers: 4,
		suffixes: [][]string{{"", "a", "~rc1", "~beta2", "^git1", "^", "~", ".post1", "+dfsg", "p1", ".git20260101"}, {"", "-1", "-2", "-10", "-1.el9", "-1.el9_4", "-1.el9_4.1", "-39.el9_8", "-bp160.1.1", "-0.1", "-160000.1.1", "-1.module+el9.1+1+abc"}},
		edges:    []string{"1.0.", "1..0", "1_0", "1.0a", "1.a", "01.0", "1." + long, "a", "1.0-1-1"}},
	"apk": {numbers: 4,
		suffixes: [][]string{{"", "", "a", "z"}, {"", "", "_alpha", "_alpha2", "_beta1", "_pre", "_rc1", "_rc10", "_p1", "_p10", "_cvs", "_svn1", "_git20260101", "_hg2", "_rc1_p2"}, {"", "", "", "~1a2b", "~9f00", "~10", "~9"}, {"", "-r0", "-r1", "-r10"}},
		edges:    []string{"1.0_foo", "1.0-1", "1.0-r", "v1.0", "1..0", "1.01", "1.001", "1.010", "1.1", "1.0ab", "1." + long, "a", "1.0_p1a", "1.0~G1"}},
	"tool": {numbers: 3,
		suffixes: [][]string{{"", "", "", "-alpha", "-alpha.1", "-alpha.beta", "-beta", "-beta.2", "-beta.11", "-rc.1", "-0", "-0.3.7", "-x.7.z.92", "-RC.1", "-20260101000000-abcdefabcdef", "-0.20260521020202-02129f16fb15"}, {"", "", "", "+001", "+20130313144700", "+build.5", "+incompatible"}},
		edges:    []string{"1", "1.0", "1.0.0.0", "01.0.0", "1.0.0-", "1.0.0-01", "v1.0.0", "1.x", "1.0.0+", "1.0." + long, "1.0.0-a..b"}},
	"pypi": {prefix: []string{"", "", "", "", "1!", "v"}, numbers: 4,
		suffixes: [][]string{{"", "", "a1", "b2", "rc1", "c1", "alpha", "beta.3", "preview4", ".pre1", "-rc-2"}, {"", "", ".post1", "-1", "post", ".rev2", ".r3"}, {"", "", ".dev0", ".dev1", "dev"}, {"", "", "+local", "+abc.5", "+5", "+ubuntu-1"}},
		edges:    []string{"1.0.x", "1.0-SNAPSHOT", "1.0+", "abc", "1." + long, "1.0 ", "1.0.post", "1.0_1"}},
	"maven": {numbers: 4,
		suffixes: [][]string{{"", "", "", "-alpha", "-alpha-1", "-alpha1", "-a1", "-beta", "-b2", "-milestone-1", "-M1", "-RC1", "-rc-2", "-CR1", "-SNAPSHOT", "-ga", "-final", ".Final", ".RELEASE", "-release", "-sp1", "-sp", ".SP2", "-jre", "-android", "-1", "-xyz", ".v20210101", "-20210101.120000-3"}},
		edges:    []string{"1", "1.0", "1.0.0", "1-ga-1", "1.0-0", "1.0.0-0.0", "1_0", "1.0+1", "2.0b", "1." + long}},
	"gem": {numbers: 4,
		suffixes: [][]string{{"", "", "", ".pre", ".pre1", ".a", ".b2", ".beta.1", ".rc1", ".alpha", "-1", "-rc1", "a", ".x"}},
		edges:    []string{"1", "1.0", "1.0.0", "1.0.a.1", "a", "1..0", "1." + long}},
	"nuget": {numbers: 4,
		suffixes: [][]string{{"", "", "", "-alpha", "-Alpha", "-BETA.2", "-beta.11", "-rc.1", "-RC.1", "-preview.7.25380.108", "-0"}, {"", "", "+sha.abc", "+1"}},
		edges:    []string{"1", "1.0", "1.0.0.0", "01.0.0", "1.0.0-", "a", "1.0.0.0.0"}},
}

func version(r *rand.Rand, s scheme) string {
	pick := func(list []string) string { return list[r.IntN(len(list))] }
	number := func() string {
		return pick([]string{"0", "1", "2", "9", "10", "11", "01", "20260101", "3"})
	}
	var b strings.Builder
	if len(s.prefix) > 0 {
		b.WriteString(pick(s.prefix))
	}
	b.WriteString(number())
	for range r.IntN(s.numbers) {
		b.WriteString("." + number())
	}
	for _, list := range s.suffixes {
		b.WriteString(pick(list))
	}
	return b.String()
}

// pairs mixes unrelated versions with near ones, where orderings differ by one part.
func pairs(eco string) []pair {
	s := schemes[eco]
	r := rand.New(rand.NewPCG(1, uint64(len(eco))+uint64(eco[0])))
	var out []pair
	for _, e := range s.edges {
		out = append(out, pair{e, e}, pair{e, "1.0"}, pair{"1.0", e}, pair{e, version(r, s)})
	}
	seen := map[pair]bool{}
	for len(out) < perEcosystem {
		a := version(r, s)
		b := version(r, s)
		if r.IntN(2) == 0 {
			// The same release with other suffixes.
			i := 0
			for _, p := range s.prefix {
				if p != "" && strings.HasPrefix(a, p) {
					i = len(p)
				}
			}
			for i < len(a) && (a[i] == '.' || a[i] >= '0' && a[i] <= '9') {
				i++
			}
			b = strings.TrimSuffix(a[:i], ".")
			for _, list := range s.suffixes {
				b += list[r.IntN(len(list))]
			}
		}
		if p := (pair{a, b}); !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func command(stdin string, name string, args ...string) ([]string, error) {
	cmd := exec.Command(name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(stdin), &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w: %s", name, err, stderr.String())
	}
	var lines []string
	sc := bufio.NewScanner(&stdout)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return lines, sc.Err()
}

func tsv(list []pair) string {
	var b strings.Builder
	for _, p := range list {
		b.WriteString(p.a + "\t" + p.b + "\n")
	}
	return b.String()
}

func dpkg(path string, list []pair) ([]string, error) {
	holds := func(a, op, b string) (bool, error) {
		cmd := exec.Command(path, "--compare-versions", a, op, b)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		err := cmd.Run()
		// A warning about the syntax is a refusal to treat it as a version.
		if stderr.Len() > 0 {
			return false, errors.New(invalid)
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return false, nil
		}
		return err == nil, err
	}
	var out []string
	for _, p := range list {
		less, err := holds(p.a, "lt", p.b)
		equal := false
		if err == nil && !less {
			equal, err = holds(p.a, "eq", p.b)
		}
		switch {
		case err != nil:
			out = append(out, invalid)
		case less:
			out = append(out, "-1")
		case equal:
			out = append(out, "0")
		default:
			out = append(out, "1")
		}
	}
	return out, nil
}

func apk(path string, list []pair) ([]string, error) {
	valid := func(v string) bool { return exec.Command(path, "version", "--check", "--quiet", v).Run() == nil }
	var out []string
	for _, p := range list {
		if !valid(p.a) || !valid(p.b) {
			out = append(out, invalid)
			continue
		}
		lines, err := command("", path, "version", "--test", p.a, p.b)
		if err != nil || len(lines) != 1 {
			return nil, fmt.Errorf("apk version %s %s: %v %v", p.a, p.b, lines, err)
		}
		answer, ok := map[string]string{"<": "-1", "=": "0", ">": "1"}[lines[0]]
		if !ok {
			return nil, fmt.Errorf("apk version %s %s: %q", p.a, p.b, lines[0])
		}
		out = append(out, answer)
	}
	return out, nil
}

const rpmProbe = `%{lua:for line in io.lines(rpm.expand("%{probe_file}")) do
local a, b = line:match("^(.-)\t(.*)$")
local ok, r = pcall(function() local x, y = rpm.ver(a), rpm.ver(b)
if x == nil or y == nil then return "invalid" end
if x < y then return "-1" elseif x == y then return "0" else return "1" end end)
print((ok and r or "invalid") .. "\n") end}`

func rpm(path, dir string, list []pair) ([]string, error) {
	file := filepath.Join(dir, "pairs.tsv")
	if err := os.WriteFile(file, []byte(tsv(list)), 0o600); err != nil {
		return nil, err
	}
	fields := strings.Fields(path)
	lines, err := command("", fields[0], append(fields[1:], "--define", "probe_file "+file, "--eval", rpmProbe)...)
	return slices.DeleteFunc(lines, func(s string) bool { return s == "" }), err
}

const nodeProbe = `const semver = require(process.argv[1]);
for (const line of require("fs").readFileSync(0, "utf8").split("\n").slice(0, -1)) {
  const [a, b] = line.split("\t");
  console.log(semver.valid(a) && semver.valid(b) ? String(semver.compare(a, b)) : "invalid");
}`

const pythonProbe = `import sys
from packaging.version import Version
for line in sys.stdin.read().split("\n")[:-1]:
    a, b = line.split("\t")
    try:
        x, y = Version(a), Version(b)
        print((x > y) - (x < y))
    except Exception:
        print("invalid")`

const rubyProbe = `STDIN.read.split("\n").each do |line|
  a, b = line.split("\t", -1)
  puts(Gem::Version.correct?(a) && Gem::Version.correct?(b) ? Gem::Version.new(a) <=> Gem::Version.new(b) : "invalid")
end`

// Maven's ComparableVersion orders each argument against the next, so each pair takes
// two places.
func maven(java, jar string, list []pair) ([]string, error) {
	var out []string
	for chunk := range slices.Chunk(list, 400) {
		args := []string{"-cp", jar, "org.apache.maven.artifact.versioning.ComparableVersion"}
		for _, p := range chunk {
			args = append(args, p.a, p.b)
		}
		lines, err := command("", java, args...)
		if err != nil {
			return nil, err
		}
		var answers []string
		for _, l := range lines {
			for op, v := range map[string]string{" < ": "-1", " == ": "0", " > ": "1"} {
				if strings.HasPrefix(l, "   ") && strings.Contains(l, op) {
					answers = append(answers, v)
				}
			}
		}
		if len(answers) != 2*len(chunk)-1 {
			return nil, fmt.Errorf("maven answered %d of %d", len(answers), 2*len(chunk)-1)
		}
		for i := range chunk {
			out = append(out, answers[2*i])
		}
	}
	return out, nil
}

const cargoManifest = `[package]
name = "probe"
version = "0.0.0"
edition = "2021"
[dependencies]
semver = "1"
`

// Precedence leaves build metadata out, which the crate's total order does not.
const cargoProbe = `use std::io::BufRead;
fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let (a, b) = line.split_once('\t').unwrap();
        match (semver::Version::parse(a), semver::Version::parse(b)) {
            (Ok(x), Ok(y)) => println!("{}", x.cmp_precedence(&y) as i8),
            _ => println!("invalid"),
        }
    }
}`

func cargo(path, dir string, list []pair) ([]string, error) {
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o700); err != nil {
		return nil, err
	}
	for name, body := range map[string]string{"Cargo.toml": cargoManifest, "src/main.rs": cargoProbe} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			return nil, err
		}
	}
	return command(tsv(list), path, "run", "--quiet", "--manifest-path", filepath.Join(dir, "Cargo.toml"))
}

const nugetProject = `<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net8.0</TargetFramework></PropertyGroup>
  <ItemGroup><PackageReference Include="NuGet.Versioning" Version="6.14.0" /></ItemGroup>
</Project>`

const nugetProbe = `using NuGet.Versioning;
string line;
while ((line = System.Console.ReadLine()) != null) {
  var f = line.Split('\t');
  System.Console.WriteLine(NuGetVersion.TryParse(f[0], out var a) && NuGetVersion.TryParse(f[1], out var b)
    ? System.Math.Sign(VersionComparer.VersionRelease.Compare(a, b)).ToString() : "invalid");
}`

func nuget(path, dir string, list []pair) ([]string, error) {
	for name, body := range map[string]string{"probe.csproj": nugetProject, "Program.cs": nugetProbe} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			return nil, err
		}
	}
	return command(tsv(list), path, "run", "--project", dir)
}

func goSemver(list []pair) []string {
	var out []string
	for _, p := range list {
		a, b := "v"+p.a, "v"+p.b
		// x/mod also takes "v1" and "v1.2", which no module version is.
		full := func(v string) bool { return semver.IsValid(v) && strings.Count(strings.SplitN(v, "-", 2)[0], ".") == 2 }
		if !full(a) || !full(b) {
			out = append(out, invalid)
			continue
		}
		out = append(out, strconv.Itoa(semver.Compare(a, b)))
	}
	return out
}

func main() {
	dpkgPath := flag.String("dpkg", "", "dpkg")
	apkPath := flag.String("apk", "", "apk of apk-tools")
	rpmPath := flag.String("rpm", "", "the rpm command, with any loader before it")
	node := flag.String("node-semver", "", "the directory of the semver package npm ships")
	python := flag.String("python", "", "a python3 that has packaging")
	ruby := flag.String("ruby", "", "ruby")
	java := flag.String("java", "java", "java, for -maven")
	jar := flag.String("maven", "", "maven-artifact.jar")
	cargoPath := flag.String("cargo", "", "cargo")
	dotnet := flag.String("dotnet", "", "dotnet")
	gomod := flag.Bool("go", false, "golang.org/x/mod/semver")
	flag.Parse()
	tmp, err := os.MkdirTemp("", "vercompare")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmp)
	run := func(eco, name string, list []pair, answer func() ([]string, error)) {
		got, err := answer()
		if err == nil && len(got) != len(list) {
			err = fmt.Errorf("%d answers for %d pairs", len(got), len(list))
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
			os.Exit(1)
		}
		var b strings.Builder
		for i, p := range list {
			b.WriteString(p.a + "\t" + p.b + "\t" + got[i] + "\n")
		}
		if err := os.WriteFile(filepath.Join(out, name+".tsv"), []byte(b.String()), 0o644); err != nil {
			panic(err)
		}
		fmt.Printf("%s: %d pairs\n", name, len(list))
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		panic(err)
	}
	if *dpkgPath != "" {
		l := pairs("deb")
		run("deb", "deb", l, func() ([]string, error) { return dpkg(*dpkgPath, l) })
	}
	if *apkPath != "" {
		l := pairs("apk")
		run("apk", "apk", l, func() ([]string, error) { return apk(*apkPath, l) })
	}
	if *rpmPath != "" {
		l := pairs("rpm")
		run("rpm", "rpm", l, func() ([]string, error) { return rpm(*rpmPath, tmp, l) })
	}
	l := pairs("tool")
	if *node != "" {
		run("tool", "npm", l, func() ([]string, error) { return command(tsv(l), "node", "-e", nodeProbe, *node) })
	}
	if *gomod {
		run("tool", "golang", l, func() ([]string, error) { return goSemver(l), nil })
	}
	if *cargoPath != "" {
		run("tool", "cargo", l, func() ([]string, error) { return cargo(*cargoPath, filepath.Join(tmp, "cargo"), l) })
	}
	if *dotnet != "" {
		n := pairs("nuget")
		dir := filepath.Join(tmp, "nuget")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			panic(err)
		}
		run("nuget", "nuget", n, func() ([]string, error) { return nuget(*dotnet, dir, n) })
	}
	if *python != "" {
		p := pairs("pypi")
		run("pypi", "pypi", p, func() ([]string, error) { return command(tsv(p), *python, "-I", "-c", pythonProbe) })
	}
	if *ruby != "" {
		g := pairs("gem")
		fields := strings.Fields(*ruby)
		run("gem", "gem", g, func() ([]string, error) {
			return command(tsv(g), fields[0], append(fields[1:], "-e", rubyProbe)...)
		})
	}
	if *jar != "" {
		m := pairs("maven")
		run("maven", "maven", m, func() ([]string, error) { return maven(*java, *jar, m) })
	}
}
