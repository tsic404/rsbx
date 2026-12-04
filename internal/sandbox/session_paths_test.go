package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSetWorkspaceAfterPrepare__ExpandsGlobPaths(t *testing.T) {
	dir := tempDirOutsideTmp(t)
	for _, helper := range []string{"rsbx-tramp", "rsbx-guard"} {
		if err := os.WriteFile(filepath.Join(dir, helper), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	root := filepath.Join(dir, "workspaces")
	cfg := testCfg()
	cfg.Sandbox.Mount = filepath.Join(dir, "mounts")
	cfg.Sandbox.Cache = filepath.Join(dir, "cache")
	cfg.Local.Paths = []string{filepath.Join(root, "*", "*", "codex-home")}
	plan, err := Prepare(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	home := filepath.Join(root, "device", "task", "codex-home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	workdir := filepath.Join(root, "device", "task", "workdir")
	if err := plan.SetWorkspace(workdir, ""); err != nil {
		t.Fatal(err)
	}
	if !plan.Local.IsLocal(home) {
		t.Errorf("%s is not local after SetWorkspace refreshed the session paths", home)
	}
	if plan.Local.IsLocal(workdir) {
		t.Errorf("sibling workdir %s became local", workdir)
	}
}

func TestSessionPathsLocalTreeInCache__RejectsAllocation(t *testing.T) {
	dir := tempDirOutsideTmp(t)
	for _, helper := range []string{"rsbx-tramp", "rsbx-guard"} {
		if err := os.WriteFile(filepath.Join(dir, helper), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cache := filepath.Join(dir, "cache")
	home := filepath.Join(cache, "device", "task", "codex-home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := testCfg()
	cfg.Sandbox.Mount = filepath.Join(dir, "mounts")
	cfg.Sandbox.Cache = cache
	cfg.Local.Paths = []string{filepath.Join(cache, "*", "*", "codex-home")}
	plan, err := Prepare(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	if err := plan.allocateSession(); err == nil {
		t.Fatal("a local tree inside the session cache was accepted")
	}
}

func TestSetWorkspaceThatBecameLocal__IsRefusedBeforeInit(t *testing.T) {
	dir := tempDirOutsideTmp(t)
	for _, helper := range []string{"rsbx-tramp", "rsbx-guard"} {
		if err := os.WriteFile(filepath.Join(dir, helper), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	root := filepath.Join(dir, "workspaces")
	task := filepath.Join(root, "device", "task")
	cfg := testCfg()
	cfg.Sandbox.Mount = filepath.Join(dir, "mounts")
	cfg.Sandbox.Cache = filepath.Join(dir, "cache")
	cfg.Local.Paths = []string{filepath.Join(root, "*", "*")}
	plan, err := Prepare(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	// The task tree appears after the client started, as multica creates it
	// before spawning the agent. The session refresh is what turns it local,
	// and the workspace must then be refused rather than served from here.
	if err := os.MkdirAll(filepath.Join(task, "workdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	// SetWorkspace runs before EnsureWorkspace, which is the only phase that
	// writes seed material through the daemon. The refusal must happen here so
	// a rejected configuration leaves the daemon's tree untouched.
	if err := plan.SetWorkspace(filepath.Join(task, "workdir"), ""); err == nil {
		t.Fatal("a workspace that became local was accepted before remote initialization")
	}
}

func TestFrozenSessionPaths__IgnoreLaterGlobMatches(t *testing.T) {
	dir := tempDirOutsideTmp(t)
	for _, helper := range []string{"rsbx-tramp", "rsbx-guard"} {
		if err := os.WriteFile(filepath.Join(dir, helper), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	root := filepath.Join(dir, "workspaces")
	cfg := testCfg()
	cfg.Sandbox.Mount = filepath.Join(dir, "mounts")
	cfg.Sandbox.Cache = filepath.Join(dir, "cache")
	cfg.Local.Paths = []string{filepath.Join(root, "*", "*", "codex-home")}
	plan, err := Prepare(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	if err := plan.SetWorkspace(filepath.Join(root, "device", "task", "workdir"), ""); err != nil {
		t.Fatal(err)
	}
	late := filepath.Join(root, "device", "task", "codex-home")
	if err := os.MkdirAll(late, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := plan.allocateSession(); err != nil {
		t.Fatal(err)
	}
	if plan.Local.IsLocal(late) {
		t.Fatal("allocation changed the frozen session path rules")
	}
}

func TestSessionPathsDuplicateWritableAndReadOnly__StaysNonWritable(t *testing.T) {
	dir := tempDirOutsideTmp(t)
	for _, helper := range []string{"rsbx-tramp", "rsbx-guard"} {
		if err := os.WriteFile(filepath.Join(dir, helper), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tree := filepath.Join(dir, "agent-home")
	if err := os.MkdirAll(tree, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := testCfg()
	cfg.Sandbox.Mount = filepath.Join(dir, "mounts")
	cfg.Sandbox.Cache = filepath.Join(dir, "cache")
	cfg.Local.Paths = []string{tree}
	cfg.Local.ReadOnlyPaths = []string{tree}
	plan, err := Prepare(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	if err := plan.allocateSession(); err != nil {
		t.Fatal(err)
	}
	if plan.Local.Writable(filepath.Join(tree, "state.json")) {
		t.Fatal("a prefix declared both writable and read-only became writable")
	}
}
