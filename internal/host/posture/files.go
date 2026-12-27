package posture

import (
	"io/fs"
	"path"
	"path/filepath"
	"strings"

	"github.com/lafke/lafke/internal/finding"
	"github.com/lafke/lafke/internal/host/system"
)

// permissions checks Unix file modes. It reads no file contents.
func (c *checker) permissions() {
	mode := func(p string) (fs.FileMode, bool) {
		info, err := c.env.Stat(p)
		if err != nil {
			return 0, false
		}
		return info.Mode(), true
	}
	expose := func(p string, severity finding.Severity, detail, fix string) {
		c.report("file-permissions", "file:"+c.env.Display(p), severity, "A sensitive file has unsafe permissions",
			c.env.Display(p)+" "+detail, fix)
	}
	for _, p := range []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/ssh/sshd_config"} {
		if m, ok := mode(p); ok && m&0o002 != 0 {
			expose(p, finding.SeverityCritical, "can be written by any user", "Remove write access for others: chmod o-w "+p)
		}
	}
	if m, ok := mode("/etc/shadow"); ok && m&0o004 != 0 {
		expose("/etc/shadow", finding.SeverityHigh, "with password hashes can be read by any user", "chmod o-r /etc/shadow")
	}
	for _, dir := range c.env.Path {
		if m, ok := mode(dir); ok && m&0o002 != 0 && m&fs.ModeSticky == 0 {
			expose(dir, finding.SeverityHigh, "is on PATH and any user can add programs to it", "Remove write access for others, or remove it from PATH.")
		}
	}

	home := filepath.ToSlash(c.env.Home)
	if home == "" {
		return
	}
	// A file is only reachable by others if the home directory lets them through.
	homeMode, ok := mode(home)
	if !ok {
		return
	}
	var reach fs.FileMode
	if homeMode&0o001 != 0 {
		reach |= 0o007
	}
	if homeMode&0o010 != 0 {
		reach |= 0o070
	}
	sshDir := path.Join(home, ".ssh")
	sshMode, hasSSH := mode(sshDir)
	if hasSSH {
		if sshMode&0o022&reach != 0 {
			expose(sshDir, finding.SeverityHigh, "can be written by other users", "chmod 700 ~/.ssh")
		}
		inner := reach
		if sshMode&0o001 == 0 {
			inner &^= 0o007
		}
		if sshMode&0o010 == 0 {
			inner &^= 0o070
		}
		entries, err := c.env.ReadDir(sshDir)
		if err != nil {
			c.unchecked("ssh-keys", "cannot list ~/.ssh")
		}
		for _, e := range entries {
			name := e.Name()
			p := path.Join(sshDir, name)
			m, ok := mode(p)
			switch {
			case !ok || m.IsDir():
			case strings.HasPrefix(name, "id_") && !strings.HasSuffix(name, ".pub") && m&0o044&inner != 0:
				expose(p, finding.SeverityMedium, "is a private key other users can read", "chmod 600 "+c.env.Display(p))
			case name == "authorized_keys" && m&0o022&inner != 0:
				expose(p, finding.SeverityHigh, "can be changed by other users, who could add their own login key", "chmod 600 ~/.ssh/authorized_keys")
			}
		}
	}
	for _, name := range []string{".netrc", ".aws/credentials", ".git-credentials"} {
		p := path.Join(home, name)
		inner := reach
		if dir := path.Dir(p); dir != home {
			if m, ok := mode(dir); !ok || m&0o001 == 0 {
				inner &^= 0o007
			}
		}
		if m, ok := mode(p); ok && m&0o044&inner != 0 {
			expose(p, finding.SeverityMedium, "stores credentials and other users can read it", "chmod 600 "+c.env.Display(p))
		}
	}
	c.done("file-permissions")
}

// sshd reads the server configuration when a server is installed. sshd uses the first
// value it reads; Match blocks, which apply to some logins only, are not evaluated.
func (c *checker) sshd(file string) {
	values := map[string]string{}
	var read func(file string, depth int) error
	read = func(file string, depth int) error {
		raw, err := c.env.ReadFile(file)
		if err != nil {
			return err
		}
		for line := range strings.Lines(string(raw)) {
			fields := strings.Fields(strings.ReplaceAll(line, "=", " "))
			if len(fields) < 2 || strings.HasPrefix(fields[0], "#") {
				continue
			}
			key := strings.ToLower(fields[0])
			switch key {
			case "match":
				return nil
			case "include":
				for _, pattern := range fields[1:] {
					pattern = strings.Trim(pattern, `"`)
					if !path.IsAbs(pattern) && !filepath.IsAbs(pattern) {
						pattern = path.Join(path.Dir(file), pattern)
					}
					for _, m := range c.env.Glob(pattern) {
						if depth < 8 {
							if err := read(filepath.ToSlash(m), depth+1); err != nil {
								return err
							}
						}
					}
				}
			default:
				if _, seen := values[key]; !seen {
					values[key] = strings.ToLower(strings.Trim(fields[1], `"`))
				}
			}
		}
		return nil
	}
	if err := read(file, 0); err != nil {
		why := "cannot read the SSH server configuration"
		if system.Denied(err) {
			why += ": permission denied"
		}
		c.unchecked("ssh-server", why)
		return
	}
	passwords := values["passwordauthentication"] != "no"
	if values["permitemptypasswords"] == "yes" && passwords {
		c.report("ssh-empty-passwords", "ssh-server", finding.SeverityHigh, "SSH accepts empty passwords",
			"PermitEmptyPasswords is yes", "Set PermitEmptyPasswords no.")
	}
	if values["permitrootlogin"] == "yes" {
		severity, detail := finding.SeverityMedium, "PermitRootLogin is yes"
		if passwords {
			severity, detail = finding.SeverityHigh, "PermitRootLogin is yes and password authentication is enabled"
		}
		c.report("ssh-root-login", "ssh-server", severity, "SSH allows direct root login", detail,
			"Set PermitRootLogin prohibit-password or no.")
	}
	c.done("ssh-server")
}

// listening reports services reachable from other machines. A port is information, not
// a vulnerability, except for protocols with no authentication of their own.
func (c *checker) listening(ports []int) {
	if len(ports) == 0 {
		c.done("listening-services")
		return
	}
	var list []string
	for _, p := range ports {
		list = append(list, itoa(p))
		switch p {
		case 23:
			c.report("telnet", "port:23", finding.SeverityMedium, "A Telnet service is listening",
				"TCP port 23 is open to other machines; Telnet sends passwords in clear text", "Disable Telnet and use SSH.")
		case 2375:
			c.report("docker-api", "port:2375", finding.SeverityHigh, "The unencrypted Docker API port is listening",
				"TCP port 2375, the conventional Docker API port without TLS, is open to other machines", "Close the port, or serve the API over TLS with client verification.")
		}
	}
	c.report("listening-services", "listening", finding.SeverityInfo, "Services accept connections from other machines",
		"TCP ports: "+strings.Join(list, ", ")+". Listening is not a vulnerability; check that each one is intended.", "")
	c.done("listening-services")
}
