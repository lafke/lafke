package inventory_test

import (
	"testing"

	"github.com/lafke/lafke/internal/host/inventory"
)

func TestNormalizeMergesPathsAndKeepsVersions(t *testing.T) {
	inv := inventory.Inventory{Components: []inventory.Component{
		{Ecosystem: "tool", Name: "node", Version: "24.1.0", Origin: "manual", Paths: []string{"/b/node"}},
		{Ecosystem: "tool", Name: "node", Version: "22.1.0", Origin: "manual", Paths: []string{"/c/node"}},
		{Ecosystem: "tool", Name: "node", Version: "24.1.0", Origin: "manual", Paths: []string{"/a/node"}},
		{Ecosystem: "deb", Name: "node", Version: "24.1.0"},
	}}
	inv.Normalize()
	if len(inv.Components) != 3 {
		t.Fatalf("components: %+v", inv.Components)
	}
	if got := inv.Components[2]; got.Version != "24.1.0" || len(got.Paths) != 2 {
		t.Fatalf("same install through two paths must merge: %+v", got)
	}
}

func TestSourceDefaults(t *testing.T) {
	c := inventory.Component{Name: "libssl3", Version: "3.0-1+b1"}
	if c.SourceName() != "libssl3" || c.Upstream() != "3.0-1+b1" {
		t.Fatal("defaults")
	}
	c.Source, c.SourceVersion = "openssl", "3.0-1"
	if c.SourceName() != "openssl" || c.Upstream() != "3.0-1" {
		t.Fatal("source wins")
	}
}
