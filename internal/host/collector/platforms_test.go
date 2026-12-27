package collector_test

import (
	"context"
	"errors"
	"testing"

	"github.com/lafke/lafke/internal/host/collector"
	"github.com/lafke/lafke/internal/host/inventory"
)

func TestMacOS(t *testing.T) {
	env := rootfs(t, "darwin", map[string]string{
		"System/Library/CoreServices/SystemVersion.plist": "<dict><key>ProductBuildVersion</key>\n<string>25C56</string><key>ProductVersion</key><string>26.2</string></dict>",
		"opt/homebrew/Cellar/openssl@3/3.4.0/x":           "",
		"opt/homebrew/Cellar/openssl@3/3.4.1/x":           "",
		"Applications/Editor.app/Contents/Info.plist":     "<dict><key>CFBundleShortVersionString</key><string>1.2</string></dict>",
		"Applications/Binary.app/Contents/Info.plist":     "bplist00....",
		"Applications/Broken.app/Contents/x":              "",
	})
	env.Exec = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case "uname":
			return []byte("25.2.0\n"), nil
		case "sysctl":
			return []byte("1\n"), nil
		case "plutil":
			return []byte(`{"CFBundleShortVersionString":"3.0","other":1}`), nil
		}
		return nil, errors.New("unexpected")
	}
	inv := collector.Collect(context.Background(), env)
	if inv.OS.ID != "macos" || inv.OS.Version != "26.2" || inv.OS.Build != "25C56" || inv.OS.Arch != "arm64" || inv.OS.Kernel != "25.2.0" {
		t.Fatalf("%+v", inv.OS)
	}
	for name, version := range map[string]string{"openssl@3": "3.4.0", "Editor": "1.2", "Binary": "3.0"} {
		if _, ok := find(inv, name, version); !ok {
			t.Fatalf("%s %s: %+v", name, version, inv.Components)
		}
	}
	if _, ok := find(inv, "openssl@3", "3.4.1"); !ok {
		t.Fatal("both brew versions are installed")
	}
	if status(inv, "applications") != inventory.StatusUnchecked {
		t.Fatalf("%+v", inv.Checks)
	}
}
