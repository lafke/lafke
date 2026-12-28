package collector_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/lafke/lafke/internal/host/collector"
	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/system"
)

// rootfs writes files into a fake root and returns an Env that reads them.
func rootfs(t *testing.T, goos string, files map[string]string) system.Env {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return system.Env{GOOS: goos, GOARCH: "amd64", Root: root}
}

func find(inv inventory.Inventory, name, version string) (inventory.Component, bool) {
	i := slices.IndexFunc(inv.Components, func(c inventory.Component) bool {
		return c.Name == name && (version == "" || c.Version == version)
	})
	if i < 0 {
		return inventory.Component{}, false
	}
	return inv.Components[i], true
}

func status(inv inventory.Inventory, name string) string {
	for _, c := range inv.Checks {
		if c.Name == name {
			return c.Status
		}
	}
	return ""
}

const debianRelease = "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n"

func TestDebian(t *testing.T) {
	env := rootfs(t, "linux", map[string]string{
		"etc/os-release":            debianRelease,
		"proc/sys/kernel/osrelease": "6.12.57+deb13-amd64\n",
		"var/lib/dpkg/status": `Package: libssl3t64
Status: install ok installed
Architecture: amd64
Source: openssl
Version: 3.5.1-1+b1
Description: x
 continued: not a field

Package: openssl
Status: deinstall ok config-files
Version: 3.0.0-1

Package: libc6
Status: hold ok installed
Source: glibc (2.41-12)
Version: 2.41-12+b1

Package: linux-image-6.12.57+deb13-amd64
Status: install ok installed
Source: linux-signed-amd64 (6.12.57+1)
Version: 6.12.57-1

Package: linux-image-6.12.48+deb13-amd64
Status: install ok installed
Source: linux-signed-amd64 (6.12.48+1)
Version: 6.12.48-1

Package: docker-ce
Status: install ok installed
Version: 5:29.1.0-1
`,
		"var/lib/apt/lists/download.docker.com_linux_debian_dists_trixie_InRelease":                    "Origin: Docker\n",
		"var/lib/apt/lists/download.docker.com_linux_debian_dists_trixie_stable_binary-amd64_Packages": "Package: docker-ce\nVersion: 5:29.1.0-1\n",
		"var/lib/apt/lists/deb.debian.org_debian_dists_trixie_InRelease":                               "Origin: Debian\n",
		"var/lib/apt/lists/deb.debian.org_debian_dists_trixie_main_binary-amd64_Packages":              "Package: libc6\nVersion: 2.41-12+b1\n",
	})
	inv := collector.Collect(context.Background(), env)
	if inv.OS.ID != "debian" || inv.OS.Codename != "trixie" || inv.OS.Kernel != "6.12.57+deb13-amd64" {
		t.Fatalf("os: %+v", inv.OS)
	}
	if status(inv, "dpkg") != inventory.StatusComplete {
		t.Fatalf("checks: %+v", inv.Checks)
	}
	ssl, ok := find(inv, "libssl3t64", "")
	if !ok || ssl.Source != "openssl" || ssl.Upstream() != "3.5.1-1+b1" {
		t.Fatalf("libssl: %+v", ssl)
	}
	if _, ok := find(inv, "openssl", ""); ok {
		t.Fatal("removed packages are not installed")
	}
	if libc, _ := find(inv, "libc6", ""); libc.Source != "glibc" || libc.Upstream() != "2.41-12" || libc.Foreign {
		t.Fatalf("libc: %+v", libc)
	}
	running, _ := find(inv, "linux-image-6.12.57+deb13-amd64", "")
	if running.Source != "linux" || running.Upstream() != "6.12.57-1" || !running.Running {
		t.Fatalf("kernel: %+v", running)
	}
	if old, _ := find(inv, "linux-image-6.12.48+deb13-amd64", ""); old.Running {
		t.Fatal("the older kernel is not running")
	}
	if d, _ := find(inv, "docker-ce", ""); !d.Foreign {
		t.Fatalf("third-party package: %+v", d)
	}
}

func TestApkPacmanAndRPM(t *testing.T) {
	alpine := collector.Collect(context.Background(), rootfs(t, "linux", map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.20.3\n",
		"lib/apk/db/installed": "P:libcrypto3\nV:3.3.2-r0\nA:x86_64\no:openssl\nL:Apache-2.0\n\nP:busybox\nV:1.36.1-r29\no:busybox\n",
	}))
	if c, ok := find(alpine, "libcrypto3", "3.3.2-r0"); !ok || c.Source != "openssl" || c.Ecosystem != "apk" || c.License != "Apache-2.0" {
		t.Fatalf("apk: %+v", alpine.Components)
	}
	arch := collector.Collect(context.Background(), rootfs(t, "linux", map[string]string{
		"etc/os-release": "ID=arch\n",
		"var/lib/pacman/local/openssl-3.4.0-1/desc": "%NAME%\nopenssl\n\n%VERSION%\n3.4.0-1\n\n%BASE%\nopenssl\n",
	}))
	if _, ok := find(arch, "openssl", "3.4.0-1"); !ok {
		t.Fatalf("pacman: %+v %+v", arch.Components, arch.Checks)
	}
	env := rootfs(t, "linux", map[string]string{"etc/os-release": "ID=almalinux\nVERSION_ID=9.5\n", "var/lib/rpm/rpmdb.sqlite": ""})
	env.Exec = func(context.Context, string, ...string) ([]byte, error) {
		return []byte("openssl-libs\t1\t3.2.2-6.el9\tx86_64\tAlmaLinux\topenssl-3.2.2-6.el9.src.rpm\tApache-2.0\ngpg-pubkey\t(none)\t1-1\t(none)\t(none)\t(none)\t(none)\nfoo\t(none)\t1.0-1\tx86_64\tAcme\t(none)\t(none)\n"), nil
	}
	alma := collector.Collect(context.Background(), env)
	if c, ok := find(alma, "openssl-libs", "1:3.2.2-6.el9"); !ok || c.Foreign || c.BuildSource != "openssl" {
		t.Fatalf("rpm: %+v", alma.Components)
	}
	if c, _ := find(alma, "foo", ""); !c.Foreign {
		t.Fatal("other vendors are foreign")
	}
}

func TestUnreadableIsNotEmpty(t *testing.T) {
	env := rootfs(t, "linux", map[string]string{"etc/os-release": "ID=fedora\n", "var/lib/rpm/x": ""})
	env.Exec = func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("boom") }
	if got := status(collector.Collect(context.Background(), env), "rpm"); got != inventory.StatusFailed {
		t.Fatalf("rpm failure: %q", got)
	}
	none := collector.Collect(context.Background(), rootfs(t, "linux", map[string]string{"etc/os-release": "ID=nixos\n"}))
	if got := status(none, "system-packages"); got != inventory.StatusUnchecked {
		t.Fatalf("unsupported: %+v", none.Checks)
	}
}

// With the apt indexes removed, as container images often do, origins are unknown.
func TestDebianWithoutAptIndexes(t *testing.T) {
	env := rootfs(t, "linux", map[string]string{
		"etc/os-release":      debianRelease,
		"var/lib/dpkg/status": "Package: gh\nStatus: install ok installed\nVersion: 2.0.0\n",
	})
	inv := collector.Collect(context.Background(), env)
	if got := status(inv, "package-origins"); got != inventory.StatusUnchecked {
		t.Fatalf("package-origins = %q", got)
	}
}

// The kernel release read inside a container is the host's, so no package of the
// container's own is the running kernel.
func TestContainerHasNoRunningKernel(t *testing.T) {
	files := map[string]string{
		"etc/os-release":            debianRelease,
		"proc/sys/kernel/osrelease": "6.12.57+deb13-amd64\n",
		"var/lib/dpkg/status": "Package: linux-image-6.12.57+deb13-amd64\nStatus: install ok installed\n" +
			"Source: linux-signed-amd64 (6.12.57+1)\nVersion: 6.12.57-1\n",
	}
	running := func() bool {
		inv := collector.Collect(context.Background(), rootfs(t, "linux", files))
		c, ok := find(inv, "linux-image-6.12.57+deb13-amd64", "")
		if !ok {
			t.Fatalf("not collected: %+v", inv.Components)
		}
		return c.Running
	}
	if !running() {
		t.Error("the host's kernel is the running one")
	}
	files[".dockerenv"] = ""
	if running() {
		t.Error("a container runs no kernel of its own")
	}
}
