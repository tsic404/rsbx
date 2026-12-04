package sandbox

import (
	"os"
	"path/filepath"
	"testing"

	"rsbx/internal/config"
	"rsbx/internal/paths"
)

// Both control bases — the mount base and the cache base — are refused when
// they sit inside a declared local tree. Either one exposes the controller's
// session directories to local content, so the check is symmetric.
//
// The alias case is the one a name comparison would miss: the local tree and
// the control base are spelled differently but resolve to the same place.
func TestSessionControlBaseInsideLocalTree__IsRejected(t *testing.T) {
	for _, base := range []string{"mount", "cache"} {
		for _, spelling := range []string{"direct", "alias"} {
			t.Run(base+"/"+spelling, func(t *testing.T) {
				dir := t.TempDir()
				tree := filepath.Join(dir, "agent")
				if err := os.Mkdir(tree, 0o700); err != nil {
					t.Fatal(err)
				}
				// The declared local root is either the tree itself or a
				// symlink that resolves to it.
				declared := tree
				if spelling == "alias" {
					declared = filepath.Join(dir, "agent-config")
					if err := os.Symlink(tree, declared); err != nil {
						t.Fatal(err)
					}
				}
				local, err := paths.New([]string{declared}, false)
				if err != nil {
					t.Fatal(err)
				}
				cfg := config.Default()
				cfg.Sandbox.Mount = filepath.Join(dir, "mounts")
				cfg.Sandbox.Cache = filepath.Join(dir, "cache")
				switch base {
				case "mount":
					cfg.Sandbox.Mount = filepath.Join(tree, "session-mount")
				case "cache":
					cfg.Sandbox.Cache = filepath.Join(tree, "session-cache")
				}
				plan := &Plan{Cfg: cfg, Local: local}
				if err := plan.allocateSession(); err == nil {
					defer plan.Close()
					t.Fatalf("%s base inside the local tree was accepted", base)
				}
				// A rejected configuration must not have allocated anything on
				// the way to the refusal.
				if _, err := os.Stat(cfg.Sandbox.Mount); err == nil && base == "mount" {
					t.Errorf("rejected mount base was created on disk")
				}
				if _, err := os.Stat(cfg.Sandbox.Cache); err == nil && base == "cache" {
					t.Errorf("rejected cache base was created on disk")
				}
			})
		}
	}
}

func TestSessionControlWithDynamicGlobOverlap__IsRejected(t *testing.T) {
	dir := t.TempDir()
	// The dynamic glob matches nothing at startup, but it can intersect the
	// mount base once a matching directory is created at runtime.
	local, err := paths.New([]string{filepath.Join(dir, "mounts", "*")}, false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Sandbox.Mount = filepath.Join(dir, "mounts")
	cfg.Sandbox.Cache = filepath.Join(dir, "cache")
	plan := &Plan{Cfg: cfg, Local: local}
	if err := plan.allocateSession(); err == nil {
		defer plan.Close()
		t.Fatal("dynamic glob overlapping mount base was accepted")
	}
}

func TestSetWorkspaceWithDynamicGlobOverlap__IsRejected(t *testing.T) {
	dir := t.TempDir()
	env := filepath.Join(dir, "workspaces")
	local, err := paths.New([]string{filepath.Join(env, "*", "*", "codex-home")}, false)
	if err != nil {
		t.Fatal(err)
	}
	// A too-broad glob that can name the workspace itself must also be refused.
	broad, err := paths.New([]string{filepath.Join(env, "*", "*")}, false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Sandbox.Mount = filepath.Join(dir, "mounts")
	cfg.Sandbox.Cache = filepath.Join(dir, "cache")
	plan := &Plan{Cfg: cfg, Local: broad}
	if err := plan.SetWorkspace(filepath.Join(env, "device", "task", "workdir"), ""); err == nil {
		t.Fatal("workspace overlapping dynamic glob was accepted")
	}
	_ = local
}

// The alias anchor has a tail that does not exist yet, so the literal spelling
// and the resolved one disagree until the session itself creates that
// directory. Comparing only the literal spelling lets the rule through and the
// worker then pins a tree that contains the session's own control base.
func TestSessionControlAliasAnchorWithMissingTail__IsRejected(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(real, alias); err != nil {
		t.Fatal(err)
	}
	local, err := paths.New([]string{filepath.Join(alias, "sessions", "*")}, false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Sandbox.Mount = filepath.Join(real, "sessions")
	cfg.Sandbox.Cache = filepath.Join(dir, "cache")
	plan := &Plan{Cfg: cfg, Local: local}
	if err := plan.allocateSession(); err == nil {
		defer plan.Close()
		t.Fatal("alias anchor with a missing tail was accepted")
	}
	// The refusal happens before allocation: nothing may be created on the way.
	if _, err := os.Stat(cfg.Sandbox.Mount); err == nil {
		t.Error("rejected mount base was created on disk")
	}
	if _, err := os.Stat(cfg.Sandbox.Cache); err == nil {
		t.Error("rejected cache base was created on disk")
	}
}

// The control-directory check and the worker must consume the same frozen
// anchor. This test freezes the rule set through SetWorkspace, retargets the
// alias, then proves three things: the controller's check coordinate is still
// the authorized tree, the spec handed to the worker carries exactly that
// coordinate, and allocation still refuses a control base inside it.
func TestSessionControlAfterAliasRetarget__UsesFrozenAnchor(t *testing.T) {
	dir := t.TempDir()
	authorized := filepath.Join(dir, "authorized")
	outside := filepath.Join(dir, "outside")
	if err := os.MkdirAll(filepath.Join(authorized, "sessions"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(outside, "sessions"), 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(authorized, alias); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Local.Paths = []string{filepath.Join(alias, "sessions", "*")}
	cfg.Sandbox.Mount = filepath.Join(authorized, "sessions", "mounts")
	cfg.Sandbox.Cache = filepath.Join(dir, "cache")
	plan := &Plan{Cfg: cfg}
	if err := plan.SetWorkspace(filepath.Join(dir, "remote", "workdir"), ""); err != nil {
		t.Fatalf("freeze session paths: %v", err)
	}
	pat := plan.Local.Patterns()[0]
	want := filepath.Join(authorized, "sessions")
	if pat.AnchorResolved != want {
		t.Fatalf("frozen anchor = %q, want %q", pat.AnchorResolved, want)
	}
	checked := pat.Canonical().Anchor
	if checked != want {
		t.Fatalf("controller checked %q, want %q", checked, want)
	}
	if delivered := plan.dynamicLocalSpecs()[0].AnchorResolved; delivered != checked {
		t.Fatalf("worker delivered %q, controller checked %q", delivered, checked)
	}

	// Move the alias after the rule set was frozen. Neither the check nor the
	// delivered spec may follow it.
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, alias); err != nil {
		t.Fatal(err)
	}
	if got := plan.Local.Patterns()[0].Canonical().Anchor; got != want {
		t.Fatalf("controller re-resolved after alias move: %q", got)
	}
	if got := plan.dynamicLocalSpecs()[0].AnchorResolved; got != want {
		t.Fatalf("worker spec re-resolved after alias move: %q", got)
	}
	if err := plan.allocateSession(); err == nil {
		defer plan.Close()
		t.Fatal("control base inside the frozen local anchor was accepted after the alias moved")
	}
	if _, err := os.Stat(cfg.Sandbox.Mount); err == nil {
		t.Error("rejected mount base was created on disk")
	}
	if _, err := os.Stat(cfg.Sandbox.Cache); err == nil {
		t.Error("rejected cache base was created on disk")
	}
}
