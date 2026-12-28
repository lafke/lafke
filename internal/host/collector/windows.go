package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/system"
)

// windowsScript only reads the registry and the installed update list.
const windowsScript = `$ErrorActionPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$v=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$a=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').PROCESSOR_ARCHITECTURE
$h=Get-HotFix
$hok=$?
$p=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
@{
os=@{product=$v.ProductName;display=$v.DisplayVersion;build=$v.CurrentBuild;ubr=$v.UBR;type=$v.InstallationType;arch=$a}
hotfixesRead=$hok
hotfixes=@($h | ForEach-Object {$_.HotFixID})
programs=@($p | Where-Object {$_.DisplayName} | ForEach-Object {@{name=$_.DisplayName;version=$_.DisplayVersion;publisher=$_.Publisher}})
} | ConvertTo-Json -Depth 4 -Compress`

func collectWindows(ctx context.Context, env system.Env, inv *inventory.Inventory) {
	inv.OS.ID = "windows"
	out, err := env.PowerShell(ctx, windowsScript, "Microsoft.PowerShell.Utility", "Microsoft.PowerShell.Management")
	var doc struct {
		OS struct {
			Product string `json:"product"`
			Display string `json:"display"`
			Build   string `json:"build"`
			UBR     *int   `json:"ubr"`
			Type    string `json:"type"`
			Arch    string `json:"arch"`
		} `json:"os"`
		HotfixesRead bool     `json:"hotfixesRead"`
		Hotfixes     []string `json:"hotfixes"`
		Programs     []struct {
			Name      string `json:"name"`
			Version   string `json:"version"`
			Publisher string `json:"publisher"`
		} `json:"programs"`
	}
	if err == nil {
		err = json.Unmarshal(bytes.TrimPrefix(bytes.TrimSpace(out), []byte("\xef\xbb\xbf")), &doc)
	}
	if err != nil || doc.OS.Build == "" {
		inv.Record("os", inventory.StatusFailed, "cannot read the Windows version and installed software")
		return
	}
	o := &inv.OS
	o.Name, o.Version, o.Variant = doc.OS.Product, doc.OS.Display, doc.OS.Type
	o.Build = "10.0." + doc.OS.Build
	if doc.OS.UBR != nil {
		o.Build += fmt.Sprintf(".%d", *doc.OS.UBR)
	}
	if a, ok := map[string]string{"AMD64": "amd64", "ARM64": "arm64", "x86": "386"}[doc.OS.Arch]; ok {
		o.Arch = a
	}
	inv.Record("os", inventory.StatusComplete, "")

	for _, id := range doc.Hotfixes {
		if strings.HasPrefix(id, "KB") {
			inv.Components = append(inv.Components, inventory.Component{Kind: inventory.KindUpdate, Ecosystem: "windows-update",
				Name: id, Version: o.Build, Origin: "windows-update", Evidence: "Get-HotFix"})
		}
	}
	if !doc.HotfixesRead {
		inv.Record("windows-updates", inventory.StatusUnchecked, "the installed update list could not be read; the build revision is used instead")
	}
	for _, p := range doc.Programs {
		c := inventory.Component{Kind: inventory.KindApplication, Ecosystem: "windows-app", Name: p.Name, Version: p.Version,
			Origin: "installer", Evidence: "uninstall registry key"}
		if p.Publisher != "" {
			c.Evidence += ", publisher " + p.Publisher
		}
		inv.Components = append(inv.Components, c)
	}
	inv.Record("installed-software", inventory.StatusComplete, "")
}
