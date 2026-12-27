package posture_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/lafke/lafke/internal/host/inventory"
	"github.com/lafke/lafke/internal/host/posture"
	"github.com/lafke/lafke/internal/host/system"
)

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
	return system.Env{GOOS: goos, Root: root}
}

func ids(r posture.Result) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, strings.TrimPrefix(f.ID, posture.Prefix)+" "+string(f.Severity))
	}
	slices.Sort(out)
	return out
}

func unchecked(r posture.Result) []string {
	var out []string
	for _, c := range r.Checks {
		if c.Status != inventory.StatusComplete {
			out = append(out, strings.TrimPrefix(c.Name, "config:"))
		}
	}
	slices.Sort(out)
	return out
}

func TestLinux(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses Unix permissions")
	}
	env := rootfs(t, "linux", map[string]string{
		"etc/shadow":                    "x",
		"etc/ufw/ufw.conf":              "ENABLED=no\n",
		"etc/ssh/sshd_config":           "Include sshd_config.d/*.conf\nPermitRootLogin no\nMatch User x\nPermitEmptyPasswords yes\n",
		"etc/ssh/sshd_config.d/10.conf": "PermitRootLogin yes\n",
		"usr/sbin/sshd":                 "",
		"etc/docker/daemon.json":        `{"hosts":["unix:///run/docker.sock","tcp://0.0.0.0:2376"]}`,
		"proc/mounts":                   "rootfs / rootfs rw 0 0\n/dev/sda1 / ext4 rw 0 0\n",
		"sys/class/block/sda1/x":        "",
		"var/run/reboot-required":       "",
		"etc/apt/apt.conf.d/20auto":     "APT::Periodic::Unattended-Upgrade \"0\";\n",
		"proc/net/tcp":                  "  sl\n 0: 00000000:0016 00000000:0000 0A\n 1: 0100007F:1F90 00000000:0000 0A\n 2: 00000000:0947 00000000:0000 0A\n 3: 00000000:1234 00000000:0000 01\n",
		"proc/net/tcp6":                 "  sl\n 0: 00000000000000000000000001000000:0050 0:0 0A\n",
		"home/u/.ssh/id_ed25519":        "key",
		"home/u/.ssh/id_ed25519.pub":    "key",
		"home/u/.ssh/authorized_keys":   "key",
		"home/u/.netrc":                 "secret-token",
		"home/private/.ssh/id_ed25519":  "key",
	})
	chmod := func(p string, m os.FileMode) {
		if err := os.Chmod(filepath.Join(env.Root, p), m); err != nil {
			t.Fatal(err)
		}
	}
	chmod("etc/shadow", 0o644)
	chmod("home/u", 0o755)
	chmod("home/u/.ssh", 0o755)
	chmod("home/u/.ssh/authorized_keys", 0o666)
	chmod("home/u/.netrc", 0o600)
	env.Home = "/home/u"
	env.Exec = func(context.Context, string, ...string) ([]byte, error) { return nil, system.ErrNotFound }
	r := posture.Check(context.Background(), env, inventory.Inventory{OS: inventory.OS{Family: "linux", ID: "debian"}})
	want := []string{
		"automatic-updates low", "disk-unencrypted low", "docker-api high", "docker-api high", "file-permissions high", "file-permissions high",
		"file-permissions medium", "firewall-disabled low", "listening-services info", "reboot-required medium", "ssh-root-login high",
	}
	if got := ids(r); !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
	for _, f := range r.Findings {
		if strings.Contains(f.Detail+f.Subject, "secret-token") || strings.Contains(f.Subject, "/home/") {
			t.Fatalf("leaked: %+v", f)
		}
		if f.ID == posture.Prefix+"listening-services" && !strings.Contains(f.Detail, "TCP ports: 22, 2375.") {
			t.Fatalf("loopback and established sockets are not exposed: %s", f.Detail)
		}
	}
	// A home directory that others cannot enter protects what is in it.
	chmod("home/private", 0o700)
	env.Home = "/home/private"
	r = posture.Check(context.Background(), env, inventory.Inventory{OS: inventory.OS{Family: "linux", ID: "debian", Container: true}})
	for _, f := range r.Findings {
		if strings.Contains(f.Subject, "id_ed25519") || strings.Contains(f.ID, "firewall") {
			t.Fatalf("unexpected: %+v", f)
		}
	}
	if !slices.Contains(unchecked(r), "host-settings") {
		t.Fatalf("%v", r.Checks)
	}
}

func TestEncryptedRootAndUnknownFirewall(t *testing.T) {
	env := rootfs(t, "linux", map[string]string{
		"proc/mounts":                        "/dev/dm-1 / ext4 rw 0 0\n",
		"sys/class/block/dm-1/dm/uuid":       "LVM-x\n",
		"sys/class/block/dm-1/slaves/dm-0/x": "",
		"sys/class/block/dm-0/dm/uuid":       "CRYPT-LUKS2-x\n",
	})
	r := posture.Check(context.Background(), env, inventory.Inventory{OS: inventory.OS{Family: "linux", ID: "arch"}})
	if len(r.Findings) != 0 {
		t.Fatalf("%v", ids(r))
	}
	got := unchecked(r)
	for _, want := range []string{"firewall", "automatic-updates", "listening-services"} {
		if !slices.Contains(got, want) {
			t.Fatalf("%s must be unchecked: %v", want, got)
		}
	}
}

func TestMacOS(t *testing.T) {
	env := rootfs(t, "darwin", map[string]string{"etc/ssh/sshd_config": "PermitRootLogin yes\n"})
	env.Exec = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch filepath.Base(name) {
		case "socketfilterfw":
			return []byte("Firewall is disabled. (State = 0)"), nil
		case "fdesetup":
			return []byte("FileVault is On."), nil
		case "csrutil":
			return []byte("System Integrity Protection status: disabled."), nil
		case "defaults":
			if args[len(args)-1] == "CriticalUpdateInstall" {
				return []byte("0\n"), nil
			}
			return nil, errors.New("does not exist")
		case "netstat":
			return []byte("tcp4 0 0 *.22 *.* LISTEN\ntcp4 0 0 127.0.0.1.80 *.* LISTEN\ntcp6 0 0 fe80::1%lo0.99 *.* LISTEN\n"), nil
		}
		return nil, errors.New("no")
	}
	r := posture.Check(context.Background(), env, inventory.Inventory{})
	want := []string{"automatic-updates medium", "firewall-disabled low", "listening-services info", "sip-disabled high", "ssh-root-login high"}
	if got := ids(r); !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
	if !slices.Contains(unchecked(r), "gatekeeper") {
		t.Fatalf("%v", r.Checks)
	}
}

func TestWindows(t *testing.T) {
	env := rootfs(t, "windows", nil)
	env.Exec = func(_ context.Context, name string, _ ...string) ([]byte, error) {
		if name == "netstat.exe" {
			return []byte("  TCP    0.0.0.0:445    0.0.0.0:0    LISTENING    4\r\n  TCP    127.0.0.1:5000    0.0.0.0:0    LISTENING    4\r\n  TCP    10.0.0.2:50000    1.2.3.4:443    ESTABLISHED    4\r\n"), nil
		}
		return []byte(`{"firewall":[{"name":"Domain","enabled":"True"},{"name":"Public","enabled":"False"}],"bitlocker":null,"noAutoUpdate":1,"uac":1,"denyRdp":0,"nla":0}`), nil
	}
	r := posture.Check(context.Background(), env, inventory.Inventory{})
	want := []string{"automatic-updates medium", "firewall-disabled medium", "listening-services info", "rdp-without-nla medium"}
	if got := ids(r); !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
	if !slices.Contains(unchecked(r), "disk-encryption") {
		t.Fatalf("%v", r.Checks)
	}
}
