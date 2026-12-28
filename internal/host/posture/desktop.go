package posture

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/lafke/lafke/internal/finding"
)

// state runs a status command and matches its answer. Anything else is unchecked.
func (c *checker) state(ctx context.Context, name, on, off string, bad func(), program string, args ...string) {
	out, err := c.env.Run(ctx, program, args...)
	switch text := string(out); {
	case err != nil:
		c.unchecked(name, "the status command failed, possibly for lack of permission")
		return
	case strings.Contains(text, off):
		bad()
	case !strings.Contains(text, on):
		c.unchecked(name, "the status command gave an unexpected answer")
		return
	}
	c.done(name)
}

func (c *checker) darwin(ctx context.Context) {
	c.permissions()
	c.state(ctx, "firewall", "enabled", "disabled", func() {
		c.report("firewall-disabled", "firewall", finding.SeverityLow, "The application firewall is off",
			"socketfilterfw reports the firewall disabled", "Turn it on in System Settings, Network, Firewall.")
	}, "/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate")
	c.state(ctx, "disk-encryption", "FileVault is On", "FileVault is Off", func() {
		c.report("disk-unencrypted", "disk", finding.SeverityMedium, "FileVault is off",
			"fdesetup reports FileVault off", "Turn on FileVault in System Settings, Privacy & Security.")
	}, "/usr/bin/fdesetup", "status")
	c.state(ctx, "system-integrity-protection", "status: enabled", "status: disabled", func() {
		c.report("sip-disabled", "sip", finding.SeverityHigh, "System Integrity Protection is disabled",
			"csrutil reports it disabled", "Enable it with csrutil enable from recovery mode.")
	}, "/usr/bin/csrutil", "status")
	c.state(ctx, "gatekeeper", "assessments enabled", "assessments disabled", func() {
		c.report("gatekeeper-disabled", "gatekeeper", finding.SeverityMedium, "Gatekeeper is disabled",
			"spctl reports assessments disabled", "Enable it: sudo spctl --master-enable")
	}, "/usr/sbin/spctl", "--status")

	const prefs = "/Library/Preferences/com.apple.SoftwareUpdate"
	// A missing key means the default, which is on.
	for key, what := range map[string]string{"AutomaticCheckEnabled": "checking for updates", "CriticalUpdateInstall": "installing security responses"} {
		if out, err := c.env.Run(ctx, "/usr/bin/defaults", "read", prefs, key); err == nil && strings.TrimSpace(string(out)) == "0" {
			c.report("automatic-updates", "updates:"+key, finding.SeverityMedium, "Automatic security updates are turned off",
				"automatic "+what+" is off ("+key+" = 0)", "Turn it on in System Settings, General, Software Update.")
		}
	}
	if out, err := c.env.Run(ctx, "/usr/bin/defaults", "read", prefs, "RecommendedUpdates"); err == nil && strings.Contains(string(out), "Identifier") {
		c.report("updates-pending", "updates", finding.SeverityMedium, "Recommended updates are waiting to be installed",
			"the last update check recorded recommended updates", "Install them from System Settings, General, Software Update.")
	}
	c.done("automatic-updates")

	out, err := c.env.Run(ctx, "/usr/sbin/netstat", "-an", "-p", "tcp")
	if err != nil {
		c.unchecked("listening-services", "netstat failed")
		return
	}
	var ports []int
	for line := range strings.Lines(string(out)) {
		f := strings.Fields(line)
		if len(f) < 6 || f[5] != "LISTEN" {
			continue
		}
		// macOS writes address.port.
		i := strings.LastIndexByte(f[3], '.')
		if i < 0 {
			continue
		}
		host, _, _ := strings.Cut(f[3][:i], "%")
		if p, err := strconv.Atoi(f[3][i+1:]); err == nil && !loopback(host) {
			ports = append(ports, p)
		}
	}
	slices.Sort(ports)
	c.listening(slices.Compact(ports))
	// macOS always ships sshd; its settings matter once Remote Login is on.
	if slices.Contains(ports, 22) {
		c.sshd("/etc/ssh/sshd_config")
	}
}

func loopback(host string) bool {
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return host == "localhost" || err == nil && addr.Unmap().IsLoopback()
}

// windowsScript only reads settings. A value that needs elevation comes back null.
const windowsScript = `$ErrorActionPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$f=@(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {@{name=$_.Name;enabled=[string]$_.Enabled}})
$b=(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus
$au=(Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU').NoAutoUpdate
$uac=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA
$ts=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
$nla=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication
@{firewall=$f;bitlocker=$(if($null -eq $b){$null}else{[string]$b});noAutoUpdate=$au;uac=$uac;denyRdp=$ts;nla=$nla} | ConvertTo-Json -Depth 3 -Compress`

func (c *checker) windows(ctx context.Context) {
	out, err := c.env.PowerShell(ctx, windowsScript,
		"Microsoft.PowerShell.Utility", "Microsoft.PowerShell.Management", "NetSecurity", "BitLocker")
	var v struct {
		Firewall []struct {
			Name    string `json:"name"`
			Enabled string `json:"enabled"`
		} `json:"firewall"`
		BitLocker    *string `json:"bitlocker"`
		NoAutoUpdate *int    `json:"noAutoUpdate"`
		UAC          *int    `json:"uac"`
		DenyRDP      *int    `json:"denyRdp"`
		NLA          *int    `json:"nla"`
	}
	if err == nil {
		err = json.Unmarshal(bytes.TrimPrefix(bytes.TrimSpace(out), []byte("\xef\xbb\xbf")), &v)
	}
	if err != nil {
		c.unchecked("settings", "PowerShell could not report the settings")
	} else {
		if len(v.Firewall) == 0 {
			c.unchecked("firewall", "firewall profiles could not be read")
		} else {
			for _, p := range v.Firewall {
				if p.Enabled == "False" {
					c.report("firewall-disabled", "firewall:"+p.Name, finding.SeverityMedium, "A Windows Firewall profile is off",
						"the "+p.Name+" profile is disabled", "Turn the profile on in Windows Security.")
				}
			}
			c.done("firewall")
		}
		switch {
		case v.BitLocker == nil:
			c.unchecked("disk-encryption", "BitLocker status needs administrator rights")
		case *v.BitLocker == "Off":
			c.report("disk-unencrypted", "disk", finding.SeverityMedium, "BitLocker protection is off",
				"the system drive is not protected", "Turn on BitLocker or device encryption.")
			c.done("disk-encryption")
		default:
			c.done("disk-encryption")
		}
		if v.NoAutoUpdate != nil && *v.NoAutoUpdate == 1 {
			c.report("automatic-updates", "updates", finding.SeverityMedium, "Automatic updates are turned off by policy",
				"NoAutoUpdate is 1", "Enable automatic updates, or make sure updates are applied another way.")
		}
		c.done("automatic-updates")
		if v.UAC != nil && *v.UAC == 0 {
			c.report("uac-disabled", "uac", finding.SeverityMedium, "User Account Control is disabled",
				"EnableLUA is 0", "Enable User Account Control.")
		}
		if v.DenyRDP != nil && *v.DenyRDP == 0 && v.NLA != nil && *v.NLA == 0 {
			c.report("rdp-without-nla", "rdp", finding.SeverityMedium, "Remote Desktop does not require Network Level Authentication",
				"Remote Desktop is enabled and UserAuthentication is 0", "Require Network Level Authentication.")
		}
		c.done("remote-access")
	}
	for _, p := range c.env.Glob("C:/ProgramData/ssh/sshd_config") {
		c.sshd(strings.ReplaceAll(p, `\`, "/"))
	}
	c.netstat(ctx)
}

func (c *checker) netstat(ctx context.Context) {
	out, err := c.env.Run(ctx, "netstat.exe", "-ano", "-p", "TCP")
	if err != nil {
		c.unchecked("listening-services", "netstat failed")
		return
	}
	var ports []int
	for line := range strings.Lines(string(out)) {
		f := strings.Fields(line)
		// The state column is translated; a listener is the row with no peer.
		if len(f) < 5 || f[0] != "TCP" || f[2] != "0.0.0.0:0" {
			continue
		}
		i := strings.LastIndexByte(f[1], ':')
		if i < 0 {
			continue
		}
		if p, err := strconv.Atoi(f[1][i+1:]); err == nil && !loopback(f[1][:i]) {
			ports = append(ports, p)
		}
	}
	slices.Sort(ports)
	c.listening(slices.Compact(ports))
}
