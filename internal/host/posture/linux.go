package posture

import (
	"context"
	"encoding/json"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/lafke/lafke/internal/finding"
)

func itoa(n int) string { return strconv.Itoa(n) }

func (c *checker) linux(ctx context.Context) {
	c.permissions()
	if c.env.Exists("/usr/sbin/sshd") {
		c.sshd("/etc/ssh/sshd_config")
	}
	c.dockerDaemon("/etc/docker/daemon.json")
	if c.inv.OS.Container {
		c.unchecked("host-settings", "firewall, disk encryption, update and network settings belong to the container's host")
		return
	}
	c.linuxFirewall(ctx)
	c.linuxDisk()
	c.linuxUpdates()
	c.linuxListening()
}

func (c *checker) linuxFirewall(ctx context.Context) {
	ufw := ""
	if raw, err := c.env.ReadFile("/etc/ufw/ufw.conf"); err == nil {
		for line := range strings.Lines(string(raw)) {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ENABLED="); ok {
				ufw = strings.ToLower(v)
			}
		}
	}
	if ufw == "yes" {
		c.done("firewall")
		return
	}
	if out, err := c.env.Run(ctx, "firewall-cmd", "--state"); err == nil && strings.TrimSpace(string(out)) == "running" {
		c.done("firewall")
		return
	}
	other := c.env.Exists("/etc/systemd/system/multi-user.target.wants/nftables.service") ||
		c.env.Exists("/etc/systemd/system/sysinit.target.wants/nftables.service") ||
		c.env.Exists("/etc/systemd/system/multi-user.target.wants/netfilter-persistent.service")
	if ufw == "no" && !other {
		c.report("firewall-disabled", "firewall", finding.SeverityLow, "The host firewall is disabled",
			"ufw is installed with ENABLED=no and no other firewall service is enabled; rules loaded by other tools are not visible without root",
			"Enable it: sudo ufw enable")
		c.done("firewall")
		return
	}
	c.unchecked("firewall", "the active packet filter rules cannot be read without root")
}

func (c *checker) linuxDisk() {
	raw, err := c.env.ReadFile("/proc/mounts")
	if err != nil {
		c.unchecked("disk-encryption", "cannot read the mount table")
		return
	}
	device := ""
	for line := range strings.Lines(string(raw)) {
		f := strings.Fields(line)
		if len(f) > 2 && f[1] == "/" && f[2] != "rootfs" {
			device = f[0]
		}
	}
	if !strings.HasPrefix(device, "/dev/") || device == "/dev/root" {
		c.unchecked("disk-encryption", "the root filesystem is not on a block device that can be inspected")
		return
	}
	name := path.Base(c.env.Resolve(device))
	if !c.env.Exists("/sys/class/block/" + name) {
		c.unchecked("disk-encryption", "cannot identify the root block device")
		return
	}
	var encrypted func(name string, depth int) bool
	encrypted = func(name string, depth int) bool {
		if uuid, err := c.env.ReadFile("/sys/class/block/" + name + "/dm/uuid"); err == nil && strings.HasPrefix(string(uuid), "CRYPT-") {
			return true
		}
		slaves, err := c.env.ReadDir("/sys/class/block/" + name + "/slaves")
		return err == nil && depth < 4 && len(slaves) > 0 && encrypted(slaves[0].Name(), depth+1)
	}
	if !encrypted(name, 0) {
		c.report("disk-unencrypted", "disk", finding.SeverityLow, "The root filesystem is not encrypted",
			"the root filesystem is on "+device+", which has no dm-crypt layer; encryption below the operating system cannot be seen",
			"Use full-disk encryption on devices that can be lost or stolen.")
	}
	c.done("disk-encryption")
}

func (c *checker) linuxUpdates() {
	if c.env.Exists("/var/run/reboot-required") {
		c.report("reboot-required", "updates", finding.SeverityMedium, "A reboot is needed to finish installing updates",
			"/var/run/reboot-required exists", "Reboot.")
	}
	if id := c.inv.OS.ID; id != "debian" && id != "ubuntu" {
		c.unchecked("automatic-updates", "automatic security update settings are checked on Debian and Ubuntu only")
		return
	}
	enabled := false
	for _, file := range append(c.env.Glob("/etc/apt/apt.conf.d/*"), "/etc/apt/apt.conf") {
		raw, err := c.env.ReadFile(file)
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(raw)) {
			line = strings.TrimSpace(line)
			if v, ok := strings.CutPrefix(line, "APT::Periodic::Unattended-Upgrade"); ok {
				// Later files override earlier ones.
				enabled = strings.Trim(v, " \t\";") != "0"
			}
		}
	}
	if !enabled || !c.installed("unattended-upgrades") {
		c.report("automatic-updates", "updates", finding.SeverityLow, "Security updates are not installed automatically",
			"unattended-upgrades is not installed and enabled; updates may be applied another way",
			"Install unattended-upgrades, or make sure updates are applied another way.")
	}
	c.done("automatic-updates")
}

func (c *checker) linuxListening() {
	var ports []int
	read := false
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		raw, err := c.env.ReadFile(file)
		if err != nil {
			continue
		}
		read = true
		for line := range strings.Lines(string(raw)) {
			f := strings.Fields(line)
			const listen = "0A"
			if len(f) < 4 || f[3] != listen {
				continue
			}
			addr, port, ok := strings.Cut(f[1], ":")
			n, err := strconv.ParseUint(port, 16, 16)
			if !ok || err != nil || loopbackHex(addr) {
				continue
			}
			ports = append(ports, int(n))
		}
	}
	if !read {
		c.unchecked("listening-services", "cannot read the socket table")
		return
	}
	slices.Sort(ports)
	c.listening(slices.Compact(ports))
}

// loopbackHex reads the kernel's address form: 32-bit words in host (little-endian) order.
func loopbackHex(s string) bool {
	if len(s) != 8 && len(s) != 32 {
		return false
	}
	raw := make([]byte, len(s)/2)
	for i := range raw {
		word, offset := i/4*4, 3-i%4
		v, err := strconv.ParseUint(s[(word+offset)*2:(word+offset)*2+2], 16, 8)
		if err != nil {
			return false
		}
		raw[i] = byte(v)
	}
	addr, ok := netip.AddrFromSlice(raw)
	return ok && addr.Unmap().IsLoopback()
}

func (c *checker) dockerDaemon(file string) {
	raw, err := c.env.ReadFile(file)
	if err != nil {
		return
	}
	var cfg struct {
		Hosts     []string `json:"hosts"`
		TLSVerify bool     `json:"tlsverify"`
	}
	if json.Unmarshal(raw, &cfg) != nil {
		c.unchecked("docker", "daemon.json is not valid JSON")
		return
	}
	for _, h := range cfg.Hosts {
		rest, ok := strings.CutPrefix(h, "tcp://")
		if ok && !cfg.TLSVerify && !strings.HasPrefix(rest, "127.") && !strings.HasPrefix(rest, "localhost") && !strings.HasPrefix(rest, "[::1]") {
			c.report("docker-api", "docker-daemon", finding.SeverityHigh, "The Docker daemon accepts unauthenticated network connections",
				"daemon.json listens on "+h+" without tlsverify, which gives anyone who connects control of the host",
				"Remove the TCP listener or enable tlsverify with client certificates.")
		}
	}
	c.done("docker")
}
