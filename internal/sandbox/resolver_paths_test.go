//go:build linux

package sandbox

import (
	"reflect"
	"testing"

	"rsbx/internal/paths"
)

func TestPrepareResolverPaths__EnabledByDefaultAndDisabledByConfig(t *testing.T) {
	dir, cfg := covAPrepareFixture(t)
	plan, err := Prepare(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	want := paths.DefaultResolverPaths()
	if got := plan.Layout().ResolverPaths; !reflect.DeepEqual(got, want) {
		t.Fatalf("resolver paths = %v, want %v", got, want)
	}
	if !plan.Local.IsLocal("/etc/hosts") || !plan.Local.IsLocal("/etc/resolv.conf") {
		t.Fatal("default resolver paths are not local")
	}
	if plan.Local.Writable("/etc/hosts") || plan.Local.Writable("/etc/resolv.conf") {
		t.Fatal("resolver paths are writable")
	}
	if plan.Local.IsLocal("/etc/passwd") {
		t.Fatal("unrelated /etc path became local")
	}
	if err := plan.refreshSessionPaths(); err != nil {
		t.Fatal(err)
	}
	if got := plan.Local.Resolvers(); !reflect.DeepEqual(got, want) {
		t.Fatalf("refreshed resolvers = %v, want %v", got, want)
	}
	if got := plan.Layout().ResolverPaths; !reflect.DeepEqual(got, want) {
		t.Fatalf("refreshed layout resolvers = %v, want %v", got, want)
	}

	dirOff, cfgOff := covAPrepareFixture(t)
	cfgOff.Local.LocalizeResolver = false
	planOff, err := Prepare(cfgOff, dirOff)
	if err != nil {
		t.Fatal(err)
	}
	defer planOff.Close()
	if got := planOff.Layout().ResolverPaths; len(got) != 0 {
		t.Fatalf("disabled resolvers = %v, want none", got)
	}
	if planOff.Local.IsLocal("/etc/hosts") || planOff.Local.IsLocal("/etc/resolv.conf") {
		t.Fatal("disabled resolver path remained local")
	}
}
