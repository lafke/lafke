// Package exposure reads what is running on a Linux system and relates it to the
// installed components that findings are about. It only reads /proc: it sends no
// traffic, never reads command lines or environments, and does not claim that
// vulnerable code runs, or that a listening port can be reached from anywhere.
package exposure

import (
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/system"
)

const (
	maxProcesses = 65536
	maxListed    = 10
)

type process struct {
	name    string
	exe     string
	libs    []string
	service string
	// container is the short ID from the control group.
	container string
	// elsewhere marks another mount namespace: its paths name other files than the
	// same paths on the host.
	elsewhere bool
	stale     bool
	listeners []finding.Listener
}

// State is the running system at one moment.
type State struct {
	processes  []process
	unreadable int
	listeners  []finding.Listener
}

// Summary is what the report says about the system as a whole.
func (s State) Summary() *finding.Runtime {
	return &finding.Runtime{Processes: len(s.processes), Unreadable: s.unreadable, Listeners: s.listeners}
}

var (
	containerID = regexp.MustCompile(`(?:docker[-/]|cri-containerd[-:]|libpod-|crio-|containerd[-/])([0-9a-f]{64})`)
	serviceUnit = regexp.MustCompile(`([^/]+)\.service(?:/|$)`)
)

// Collect reads the running processes and listening sockets.
func Collect(ctx context.Context, env system.Env, inv *inventory.Inventory) State {
	var s State
	if env.GOOS != "linux" {
		inv.Record("runtime", inventory.StatusUnchecked, "running processes are inspected on Linux only")
		return s
	}
	entries, err := env.ReadDir("/proc")
	if err != nil {
		inv.Record("runtime", inventory.StatusFailed, "cannot read /proc")
		return s
	}
	mounts, _ := env.ReadLink("/proc/self/ns/mnt")
	sockets := map[string]map[string]finding.Listener{} // by network namespace, then inode
	owned := map[string]bool{}
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		if ctx.Err() != nil || len(s.processes) >= maxProcesses {
			inv.Record("runtime", inventory.StatusFailed, "not every process was inspected")
			break
		}
		dir := "/proc/" + e.Name()
		exe, err := env.ReadLink(dir + "/exe")
		if err != nil {
			// Kernel threads and processes that just exited have no executable.
			if errors.Is(err, fs.ErrPermission) {
				s.unreadable++
			}
			continue
		}
		var p process
		p.exe, p.stale = deleted(exe)
		if raw, err := env.ReadFile(dir + "/comm"); err == nil {
			p.name = strings.TrimSpace(string(raw))
		}
		if raw, err := env.ReadFile(dir + "/cgroup"); err == nil {
			if m := containerID.FindSubmatch(raw); m != nil {
				p.container = string(m[1][:12])
			}
			for line := range strings.Lines(string(raw)) {
				if units := serviceUnit.FindAllStringSubmatch(strings.TrimSpace(line), -1); units != nil {
					// The innermost unit: a user's service sits under user@.service.
					p.service = units[len(units)-1][1]
				}
			}
		}
		if ns, err := env.ReadLink(dir + "/ns/mnt"); err == nil && mounts != "" {
			p.elsewhere = ns != mounts
		}
		maps, err := env.ReadFile(dir + "/maps")
		if err != nil && errors.Is(err, fs.ErrPermission) {
			s.unreadable++
		}
		for line := range strings.Lines(string(maps)) {
			// address perms offset device inode path
			fields := strings.Fields(line)
			if len(fields) < 6 || !strings.Contains(fields[1], "x") || !strings.HasPrefix(fields[5], "/") {
				continue
			}
			lib, gone := deleted(strings.Join(fields[5:], " "))
			p.stale = p.stale || gone
			if lib != p.exe && !slices.Contains(p.libs, lib) {
				p.libs = append(p.libs, lib)
			}
		}

		netns, _ := env.ReadLink(dir + "/ns/net")
		if sockets[netns] == nil {
			sockets[netns] = listening(env, dir+"/net")
		}
		fds, err := env.ReadDir(dir + "/fd")
		if err != nil && errors.Is(err, fs.ErrPermission) {
			s.unreadable++
		}
		for _, fd := range fds {
			target, err := env.ReadLink(dir + "/fd/" + fd.Name())
			if err != nil {
				continue
			}
			inode, ok := strings.CutPrefix(target, "socket:[")
			if !ok {
				continue
			}
			inode = strings.TrimSuffix(inode, "]")
			l, ok := sockets[netns][inode]
			if !ok {
				continue
			}
			owned[netns+" "+inode] = true
			l.Process, l.Service, l.Container = p.name, p.service, p.container
			if !slices.Contains(p.listeners, l) {
				p.listeners = append(p.listeners, l)
				s.listeners = append(s.listeners, l)
			}
		}
		s.processes = append(s.processes, p)
	}
	// Sockets whose owner could not be read are still listening.
	if len(sockets) == 0 {
		sockets[""] = listening(env, "/proc/net")
	}
	for netns, byInode := range sockets {
		for inode, l := range byInode {
			if !owned[netns+" "+inode] {
				s.listeners = append(s.listeners, l)
			}
		}
	}
	slices.SortFunc(s.listeners, func(a, b finding.Listener) int {
		return strings.Compare(a.Protocol+a.Address+strconv.Itoa(a.Port)+a.Process, b.Protocol+b.Address+strconv.Itoa(b.Port)+b.Process)
	})
	s.listeners = slices.Compact(s.listeners)
	if s.unreadable > 0 {
		inv.Record("runtime", inventory.StatusUnchecked,
			"some processes of other users cannot be read without privileges, so what they use is unknown")
	}
	return s
}

func deleted(name string) (string, bool) {
	cut, ok := strings.CutSuffix(name, " (deleted)")
	return cut, ok
}

// listening reads the sockets that wait for traffic, by inode.
func listening(env system.Env, dir string) map[string]finding.Listener {
	out := map[string]finding.Listener{}
	for _, t := range []struct{ file, proto, state string }{
		{"tcp", "tcp", "0A"}, {"tcp6", "tcp", "0A"}, {"udp", "udp", "07"}, {"udp6", "udp", "07"},
	} {
		raw, err := env.ReadFile(path.Join(dir, t.file))
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(raw)) {
			// sl local remote state ... inode
			f := strings.Fields(line)
			if len(f) < 10 || f[3] != t.state {
				continue
			}
			addr, port, ok := address(f[1])
			if !ok || f[9] == "0" {
				continue
			}
			l := finding.Listener{Protocol: t.proto, Address: addr.String(), Port: port, Scope: "address"}
			switch {
			case addr.IsUnspecified():
				l.Scope = "all-interfaces"
			case addr.IsLoopback():
				l.Scope = "loopback"
			}
			out[f[9]] = l
		}
	}
	return out
}

// address decodes the kernel's hex "ADDRESS:PORT", whose address is a sequence of
// 32-bit words in the processor's little-endian order.
func address(s string) (netip.Addr, int, bool) {
	host, port, ok := strings.Cut(s, ":")
	raw, err := hex.DecodeString(host)
	if !ok || err != nil || len(raw) != 4 && len(raw) != 16 {
		return netip.Addr{}, 0, false
	}
	for i := 0; i < len(raw); i += 4 {
		slices.Reverse(raw[i : i+4])
	}
	a, _ := netip.AddrFromSlice(raw)
	n, err := strconv.ParseUint(port, 16, 16)
	return a.Unmap(), int(n), err == nil
}

// Annotate records on each vulnerability finding what the running system showed about
// its component. files maps installed files to the package that owns them.
func (s State) Annotate(findings []finding.Finding, inv inventory.Inventory, files map[string]string, env system.Env) {
	if env.GOOS != "linux" {
		return
	}
	byPackage := map[string][]string{}
	for file, pkg := range files {
		byPackage[pkg] = append(byPackage[pkg], file)
	}
	// Processes use paths through /usr where package lists may not.
	resolved := map[string]string{}
	resolve := func(file string) string {
		if r, ok := resolved[file]; ok {
			return r
		}
		r := env.Resolve(file)
		resolved[file] = r
		return r
	}
	for i := range findings {
		a := findings[i].Advisory
		if a == nil {
			continue
		}
		e := &finding.Exposure{State: finding.RuntimeUnknown}
		findings[i].Exposure = e

		paths := map[string]bool{}
		kernel, running := false, false
		for _, c := range inv.Components {
			named := c.SourceName() == a.Component || c.Name == a.Component || c.BuildSource == a.Component
			if !named || c.SourceVersion != a.Installed && c.Version != a.Installed {
				continue
			}
			if strings.HasPrefix(c.Name, "linux-image-") || c.Ecosystem == "rpm" && inventory.KernelImage(c.Name) {
				kernel, running = true, running || c.Running
			}
			for _, f := range byPackage[c.Name] {
				paths[resolve(f)] = true
			}
		}
		for _, p := range a.Paths {
			paths[p] = true
		}
		switch {
		case kernel && running:
			e.State, e.Detail = finding.RuntimeRunning, "this is the running kernel"
			continue
		case len(paths) == 0:
			e.Detail = "the files of this component are not known"
			continue
		}

		used := false
		for _, p := range s.processes {
			if p.elsewhere {
				continue
			}
			via := ""
			switch {
			case paths[p.exe] || paths[env.Display(p.exe)]:
				via = "executable"
			case slices.ContainsFunc(p.libs, func(l string) bool { return paths[l] }):
				via = "library"
			default:
				continue
			}
			used = true
			e.RestartPending = e.RestartPending || p.stale
			e.Processes = addName(e.Processes, p.name)
			e.Services = addName(e.Services, p.service)
			e.Containers = addName(e.Containers, p.container)
			for _, l := range p.listeners {
				l.Via = via
				if len(e.Listeners) < maxListed && !slices.Contains(e.Listeners, l) {
					e.Listeners = append(e.Listeners, l)
				}
			}
		}
		switch {
		case used:
			e.State = finding.RuntimeRunning
		case s.unreadable > 0 || len(s.processes) == 0:
			e.Detail = "not every process could be read"
		default:
			e.State, e.Detail = finding.RuntimeNotObserved, "no process used it at the moment of the scan; it may start later"
		}
	}
}

func addName(list []string, name string) []string {
	if name == "" || len(list) >= maxListed || slices.Contains(list, name) {
		return list
	}
	return append(list, name)
}
