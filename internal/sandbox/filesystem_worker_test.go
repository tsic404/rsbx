package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"rsbx/internal/config"
	"rsbx/internal/paths"
	"rsbx/internal/workspace"
)

// covBAllocPlan returns a plan with this session's mount and scratch
// directories already allocated under fresh bases.
func covBAllocPlan(t *testing.T) (*Plan, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	cfg := testCfg()
	cfg.Sandbox.Mount = filepath.Join(dir, "mounts")
	cfg.Sandbox.Cache = filepath.Join(dir, "cache")
	plan := &Plan{Cfg: cfg}
	if err := plan.allocateSession(); err != nil {
		t.Fatalf("allocate session: %v", err)
	}
	t.Cleanup(func() { _ = plan.Close() })
	return plan, cfg
}

// covBNewResource allocates one real session directory and pins it.
func covBNewResource(t *testing.T) (sessionResource, string) {
	t.Helper()
	base := filepath.Join(t.TempDir(), "cache")
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, sessionDirPrefix)
	if err != nil {
		t.Fatal(err)
	}
	r, err := newSessionResource(base, dir)
	if err != nil {
		t.Fatalf("pin session directory: %v", err)
	}
	return r, dir
}

func TestNewSessionResource__RecordsAllocatedDirectoryIdentity(t *testing.T) {
	r, dir := covBNewResource(t)
	canonical, err := resolvedPath(filepath.Dir(dir))
	if err != nil {
		t.Fatal(err)
	}
	if r.Base != canonical || r.Name != filepath.Base(dir) || r.Tree {
		t.Fatalf("resource = %+v, want base %s name %s without scratch tree", r, canonical, filepath.Base(dir))
	}
	bfi, err := os.Lstat(canonical)
	if err != nil {
		t.Fatal(err)
	}
	bdev, bino, err := dirIdentity(bfi)
	if err != nil {
		t.Fatal(err)
	}
	if r.BaseDev != bdev || r.BaseIno != bino {
		t.Errorf("base identity = (%d,%d), want (%d,%d)", r.BaseDev, r.BaseIno, bdev, bino)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	dev, ino, err := dirIdentity(fi)
	if err != nil {
		t.Fatal(err)
	}
	if r.Dev != dev || r.Ino != ino {
		t.Errorf("resource identity = (%d,%d), want (%d,%d)", r.Dev, r.Ino, dev, ino)
	}
	full, err := r.verify()
	if err != nil {
		t.Fatalf("freshly pinned resource failed verification: %v", err)
	}
	if full != filepath.Join(canonical, r.Name) {
		t.Errorf("verify returned %s, want %s", full, filepath.Join(canonical, r.Name))
	}
}

func TestNewSessionResource__RefusesPathsItDidNotAllocate(t *testing.T) {
	base := filepath.Join(t.TempDir(), "cache")
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(base, "assets")
	nested := filepath.Join(base, "nested", "session-x")
	fileSession := filepath.Join(base, "session-file")
	baseFile := filepath.Join(base, "base-file")
	for _, dir := range []string{foreign, nested} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{fileSession, baseFile} {
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ name, base, path string }{
		{"no base or path", "", foreign},
		{"no path", base, ""},
		{"not a session name", base, foreign},
		{"not directly below the base", base, nested},
		{"missing base", filepath.Join(base, "absent"), filepath.Join(base, "absent", "session-x")},
		{"base is a file", baseFile, filepath.Join(baseFile, "session-x")},
		{"resource is a file", base, fileSession},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := newSessionResource(tc.base, tc.path); err == nil {
				t.Fatalf("pinned an unallocated session resource %s below %s", tc.path, tc.base)
			}
		})
	}
}

func TestSessionResourceVerify__DetectsReplacedAndRetargetedDirectories(t *testing.T) {
	t.Run("entry removed", func(t *testing.T) {
		r, dir := covBNewResource(t)
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		if _, err := r.verify(); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("verify after removal = %v, want not-exist", err)
		}
		if err := r.remove(); err != nil {
			t.Fatalf("already released directory reported as an error: %v", err)
		}
	})
	t.Run("entry replaced by a new directory", func(t *testing.T) {
		r, dir := covBNewResource(t)
		if err := os.Rename(dir, dir+".moved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := r.verify(); err == nil || !strings.Contains(err.Error(), "no longer names the allocated directory") {
			t.Fatalf("replacement directory accepted: %v", err)
		}
		if err := r.remove(); err == nil {
			t.Fatal("removal accepted a replacement directory that reused the session name")
		}
		if _, err := os.Stat(dir); err != nil {
			t.Fatalf("replacement directory was removed: %v", err)
		}
	})
	t.Run("entry replaced by a file", func(t *testing.T) {
		r, dir := covBNewResource(t)
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := r.verify(); err == nil {
			t.Fatal("a regular file passed verification as the allocated directory")
		}
		if err := r.remove(); err == nil {
			t.Fatal("removal accepted a file that reused the session name")
		}
	})
	t.Run("base retargeted through a symlink", func(t *testing.T) {
		r, _ := covBNewResource(t)
		moved := r.Base + ".real"
		if err := os.Rename(r.Base, moved); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(moved, r.Base); err != nil {
			t.Fatal(err)
		}
		if _, err := r.verify(); err == nil || !strings.Contains(err.Error(), "now resolves to") {
			t.Fatalf("retargeted base accepted: %v", err)
		}
	})
	t.Run("base replaced in place", func(t *testing.T) {
		r, _ := covBNewResource(t)
		if err := os.Rename(r.Base, r.Base+".moved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(r.Base, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := r.verify(); err == nil || !strings.Contains(err.Error(), "no longer names the configured base") {
			t.Fatalf("replacement base accepted: %v", err)
		}
	})
	t.Run("base removed", func(t *testing.T) {
		r, _ := covBNewResource(t)
		if err := os.RemoveAll(r.Base); err != nil {
			t.Fatal(err)
		}
		if _, err := r.verify(); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("verify after base removal = %v, want not-exist", err)
		}
		if err := r.remove(); err != nil {
			t.Fatalf("resource below a removed base reported as an error: %v", err)
		}
	})
	t.Run("non-canonical base", func(t *testing.T) {
		r, _ := covBNewResource(t)
		r.Base += string(filepath.Separator)
		if _, err := r.verify(); err == nil || !strings.Contains(err.Error(), "not canonical") {
			t.Fatalf("non-canonical base accepted: %v", err)
		}
	})
	t.Run("name with a directory component", func(t *testing.T) {
		r, _ := covBNewResource(t)
		r.Name = filepath.Join("nested", filepath.Base(r.Name))
		if _, err := r.verify(); err == nil || !strings.Contains(err.Error(), "not an allocated session directory") {
			t.Fatalf("name with a directory component accepted: %v", err)
		}
	})
	t.Run("scratch tree removed recursively", func(t *testing.T) {
		r, dir := covBNewResource(t)
		if err := os.WriteFile(filepath.Join(dir, "scratch"), []byte("dispose"), 0o600); err != nil {
			t.Fatal(err)
		}
		r.Tree = true
		if err := r.remove(); err != nil {
			t.Fatalf("scratch tree removal: %v", err)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("scratch tree survived removal: %v", err)
		}
	})
	t.Run("mount point removal refuses content", func(t *testing.T) {
		r, dir := covBNewResource(t)
		content := filepath.Join(dir, "entry")
		if err := os.WriteFile(content, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := r.remove(); err == nil || !strings.Contains(err.Error(), "remove session resource") {
			t.Fatalf("populated mount point reported as released: %v", err)
		}
		if _, err := os.Stat(content); err != nil {
			t.Fatalf("removal deleted content under the mount point: %v", err)
		}
	})
}

func TestRemoveOwnedSessionDir__TreatsMissingAsReleasedAndRefusesForeign(t *testing.T) {
	if err := removeOwnedSessionDir("", "", false); err != nil {
		t.Fatalf("empty ownership request reported an error: %v", err)
	}
	dir := t.TempDir()
	base := filepath.Join(dir, "base")
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := removeOwnedSessionDir(base, filepath.Join(base, "session-missing"), false); err != nil {
		t.Fatalf("missing session directory reported an error: %v", err)
	}
	absent := filepath.Join(dir, "absent")
	if err := removeOwnedSessionDir(absent, filepath.Join(absent, "session-x"), false); err != nil {
		t.Fatalf("session directory below a missing base reported an error: %v", err)
	}
	if err := removeOwnedSessionDir(base, filepath.Join(base, "assets"), true); err == nil {
		t.Fatal("cleanup accepted a directory that is not a session resource")
	}
	sessionDir, err := os.MkdirTemp(base, sessionDirPrefix)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessionDir, "child"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeOwnedSessionDir(base, sessionDir, true); err != nil {
		t.Fatalf("owned scratch tree removal: %v", err)
	}
	if _, err := os.Stat(sessionDir); !os.IsNotExist(err) {
		t.Fatalf("owned scratch tree survived removal: %v", err)
	}
}

func TestFilesystemResources__PinsMountAndScratchTree(t *testing.T) {
	plan, cfg := covBAllocPlan(t)
	resources, err := plan.filesystemResources()
	if err != nil {
		t.Fatalf("pin allocated resources: %v", err)
	}
	if len(resources) != 2 || resources[0].Tree || !resources[1].Tree {
		t.Fatalf("resources = %+v, want a mount point and a scratch tree", resources)
	}
	for _, r := range resources {
		if r.Name != plan.sessionID {
			t.Errorf("resource %s does not belong to session %s", r.Name, plan.sessionID)
		}
		if _, err := r.verify(); err != nil {
			t.Errorf("pinned resource %s fails verification: %v", r.Name, err)
		}
	}
	mount, cache := plan.Mount, plan.Cache
	plan.Mount = filepath.Join(cfg.Sandbox.Mount, "manual")
	if _, err := plan.filesystemResources(); err == nil {
		t.Fatal("a mount point that is not an allocated session directory was pinned")
	}
	plan.Mount = mount
	plan.Cache = cache + "-manual"
	if _, err := plan.filesystemResources(); err == nil {
		t.Fatal("a scratch path that is not an allocated session directory was pinned")
	}
	empty := &Plan{Cfg: testCfg()}
	empty.Cfg.Sandbox.Mount = ""
	if _, err := empty.filesystemResources(); err == nil {
		t.Fatal("resources were pinned without a configured base")
	}
}

func TestRefreshSessionPaths__AddsLiveTreesAndKeepsTheStartupSnapshot(t *testing.T) {
	root := t.TempDir()
	startup := filepath.Join(root, "device", "task", "codex-home")
	if err := os.MkdirAll(startup, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := testCfg()
	cfg.Local.Paths = []string{filepath.Join(root, "*", "*", "codex-home")}
	plan := &Plan{Cfg: cfg}
	local, err := paths.New(cfg.Local.Paths, false)
	if err != nil {
		t.Fatal(err)
	}
	plan.Local = local
	if !plan.Local.IsLocal(startup) {
		t.Fatalf("startup tree %s missing from the snapshot", startup)
	}
	if err := os.RemoveAll(startup); err != nil {
		t.Fatal(err)
	}
	late := filepath.Join(root, "device2", "task2", "codex-home")
	if err := os.MkdirAll(late, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := plan.refreshSessionPaths(); err != nil {
		t.Fatalf("refresh session paths: %v", err)
	}
	if !plan.Local.IsLocal(startup) {
		t.Error("refresh dropped a tree the startup snapshot had declared local")
	}
	if !plan.Local.IsLocal(late) {
		t.Error("refresh missed a tree that appeared after the snapshot")
	}

	readOnly := filepath.Join(root, "readonly-home")
	if err := os.MkdirAll(readOnly, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg.Local.ReadOnlyPaths = []string{readOnly}
	if err := plan.refreshSessionPaths(); err != nil {
		t.Fatalf("refresh read-only tree: %v", err)
	}
	if !plan.Local.IsLocal(readOnly) || plan.Local.Writable(readOnly) {
		t.Errorf("read-only tree %s = local %v writable %v", readOnly, plan.Local.IsLocal(readOnly), plan.Local.Writable(readOnly))
	}

	// A workspace that the refresh made local must be refused here, before the
	// daemon tree is initialized.
	plan.Workspace = &workspace.Spec{Path: readOnly}
	if err := plan.refreshSessionPaths(); err == nil {
		t.Fatal("a workspace that became local was accepted by the refresh")
	}

	frozen := &Plan{Cfg: cfg, Workspace: &workspace.Spec{Path: "/daemon/work"}}
	empty, err := paths.New(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	frozen.Local = empty
	if err := frozen.refreshSessionPaths(); err != nil {
		t.Fatalf("refresh with a remote workspace: %v", err)
	}
	if frozen.Workspace == nil || frozen.Workspace.Path != "/daemon/work" || frozen.Workspace.Local != frozen.Local {
		t.Errorf("workspace was not re-frozen with the refreshed paths: %+v", frozen.Workspace)
	}

	bad := &Plan{Cfg: testCfg()}
	bad.Cfg.Local.Paths = []string{"relative/tree"}
	if err := bad.refreshSessionPaths(); err == nil {
		t.Fatal("relative local path accepted")
	}
	bad = &Plan{Cfg: testCfg()}
	bad.Cfg.Local.ReadOnlyPaths = []string{"relative/tree"}
	if err := bad.refreshSessionPaths(); err == nil {
		t.Fatal("relative read-only path accepted")
	}
}

func TestAllocateSession__RefusesIncompleteOrOverlappingConfiguration(t *testing.T) {
	newPlan := func() *Plan {
		base := t.TempDir()
		cfg := testCfg()
		cfg.Sandbox.Mount = filepath.Join(base, "mounts")
		cfg.Sandbox.Cache = filepath.Join(base, "cache")
		return &Plan{Cfg: cfg}
	}
	plan := newPlan()
	plan.Cfg.Sandbox.Cache = ""
	if err := plan.allocateSession(); err == nil {
		t.Fatal("allocation without a cache base succeeded")
	}
	plan = newPlan()
	plan.Cfg.Sandbox.Mount = ""
	if err := plan.allocateSession(); err == nil {
		t.Fatal("allocation without a mount base succeeded")
	}
	allocated, _ := covBAllocPlan(t)
	if err := allocated.allocateSession(); err == nil {
		t.Fatal("a second allocation for the same session succeeded")
	}
	plan = newPlan()
	if err := os.MkdirAll(filepath.Dir(plan.Cfg.Sandbox.Mount), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(plan.Cfg.Sandbox.Mount, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := plan.allocateSession(); err == nil {
		t.Fatal("allocation below a mount base that is a file succeeded")
	}
	plan = newPlan()
	if err := os.WriteFile(plan.Cfg.Sandbox.Cache, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := plan.allocateSession(); err == nil {
		t.Fatal("allocation with a cache base that is a file succeeded")
	}
	plan = newPlan()
	plan.Workspace = &workspace.Spec{Path: "/daemon/work"}
	if err := plan.allocateSession(); err == nil || !strings.Contains(err.Error(), "frozen") {
		t.Fatalf("allocation before the workspace rules were frozen: %v", err)
	}
	plan = newPlan()
	plan.Cfg.Local.Paths = []string{"relative/tree"}
	if err := plan.allocateSession(); err == nil {
		t.Fatal("allocation with a relative local tree succeeded")
	}
	plan = newPlan()
	planBase := filepath.Dir(plan.Cfg.Sandbox.Cache)
	loopTree := filepath.Join(planBase, "tree-loop")
	if err := os.Symlink(loopTree, loopTree); err != nil {
		t.Fatal(err)
	}
	plan.Cfg.Local.Paths = []string{loopTree}
	if err := plan.allocateSession(); err == nil {
		t.Fatal("allocation with an unresolvable local tree succeeded")
	}
	plan = newPlan()
	base := filepath.Dir(plan.Cfg.Sandbox.Cache)
	loop := filepath.Join(base, "loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	plan.Cfg.Sandbox.Cache = loop
	plan.Cfg.Local.Paths = []string{base}
	if err := plan.allocateSession(); err == nil {
		t.Fatal("allocation through an unresolvable control base succeeded")
	}
}

func TestAllocateSessionMountCreationFailure__RemovesTheScratchDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission bits do not restrict root")
	}
	dir := t.TempDir()
	cfg := testCfg()
	cfg.Sandbox.Cache = filepath.Join(dir, "cache")
	cfg.Sandbox.Mount = filepath.Join(dir, "mounts")
	if err := os.MkdirAll(cfg.Sandbox.Mount, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfg.Sandbox.Mount, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cfg.Sandbox.Mount, 0o700) })
	plan := &Plan{Cfg: cfg}
	if err := plan.allocateSession(); err == nil {
		t.Fatal("allocation succeeded without creating the session mount directory")
	}
	entries, err := os.ReadDir(cfg.Sandbox.Cache)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("failed allocation left %d scratch entries behind", len(entries))
	}
	if plan.sessionID != "" || plan.Mount != "" || plan.Cache != "" {
		t.Fatalf("failed allocation published a session: %q %q %q", plan.sessionID, plan.Mount, plan.Cache)
	}
}

func TestAllocateSession__CreatesDisjointSessionDirectories(t *testing.T) {
	first, cfg := covBAllocPlan(t)
	second := &Plan{Cfg: cfg}
	if err := second.allocateSession(); err != nil {
		t.Fatalf("second session allocation: %v", err)
	}
	t.Cleanup(func() { _ = second.Close() })
	if first.sessionID == second.sessionID || first.Mount == second.Mount || first.Cache == second.Cache {
		t.Fatalf("sessions share runtime directories: %q/%q vs %q/%q", first.sessionID, first.Mount, second.sessionID, second.Mount)
	}
	if !strings.HasPrefix(first.sessionID, sessionDirPrefix) || filepath.Base(first.Mount) != first.sessionID {
		t.Errorf("session %q has mount %s", first.sessionID, first.Mount)
	}
	for _, dir := range []string{first.Mount, first.Cache} {
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("session directory %s: %v", dir, err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Errorf("session directory %s mode = %o, want 700", dir, fi.Mode().Perm())
		}
	}
}

func TestMountEntries__MatchesOnlyTheExactMountPoint(t *testing.T) {
	dir := t.TempDir()
	entries, err := mountEntries(dir)
	if err != nil {
		t.Fatalf("inspect plain directory: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("plain directory %s was reported as a mount point", dir)
	}
	attached, err := mountAttached(dir)
	if err != nil || attached {
		t.Fatalf("mountAttached(%s) = %v, %v, want false", dir, attached, err)
	}
	missing := filepath.Join(dir, "missing")
	if entries, err := mountEntries(missing); err != nil || len(entries) != 0 {
		t.Fatalf("missing path unexpectedly matched mountinfo: %v, %v", entries, err)
	}
	if attached, err := mountAttached(missing); err != nil || attached {
		t.Fatalf("mountAttached(%s) = %v, %v, want false", missing, attached, err)
	}
	if got := mountEscaper.Replace(`\040\011\012\134`); got != " \t\n\\" {
		t.Errorf("mountinfo escape decoding = %q", got)
	}
	if err := (&Plan{}).detachOwnedMount(); err != nil {
		t.Fatalf("detach without an allocated mount reported an error: %v", err)
	}
	plain := &Plan{mountDir: dir}
	if err := plain.detachOwnedMount(); err != nil {
		t.Fatalf("detaching a plain directory reported an error: %v", err)
	}
}

// covBProcessWorker starts a short-lived process that stands in for the
// filesystem worker, so stop can observe a real exit status.
func covBProcessWorker(t *testing.T, script string) *filesystemWorker {
	t.Helper()
	cmd := exec.Command("sh", "-c", script)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	control, controlW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	w := &filesystemWorker{cmd: cmd, control: controlW, done: make(chan struct{})}
	go func() {
		w.waitErr = cmd.Wait()
		close(w.done)
	}()
	t.Cleanup(func() {
		<-w.done
		_ = control.Close()
		_ = controlW.Close()
	})
	return w
}

func TestStopFilesystem__ReportsWorkerExitStatusOnce(t *testing.T) {
	plan := &Plan{}
	if plan.FilesystemDone() != nil {
		t.Fatal("a session without a worker exposed a done channel")
	}
	if err := plan.StopFilesystem(); err != nil {
		t.Fatalf("stopping a session without a worker: %v", err)
	}
	healthy := covBProcessWorker(t, "exit 0")
	plan.filesystem = healthy
	if plan.FilesystemDone() != healthy.done {
		t.Fatal("FilesystemDone did not expose the worker's own channel")
	}
	if err := plan.StopFilesystem(); err != nil {
		t.Fatalf("stopping a cleanly exited worker: %v", err)
	}
	if err := plan.StopFilesystem(); err != nil {
		t.Fatalf("repeated stop reported a second failure: %v", err)
	}

	failing := &Plan{filesystem: covBProcessWorker(t, "exit 3")}
	err := failing.StopFilesystem()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("failed worker stop = %v, want its exit status", err)
	}
	if again := failing.StopFilesystem(); again != err {
		t.Errorf("repeated stop = %v, want the recorded %v", again, err)
	}
}

func TestClose__ReportsWorkerFailureOnlyOnce(t *testing.T) {
	if err := (&Plan{}).Close(); err != nil {
		t.Fatalf("closing an unused plan: %v", err)
	}
	plan := &Plan{filesystem: covBProcessWorker(t, "exit 3")}
	err := plan.Close()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("Close with a failed worker = %v, want its exit status", err)
	}
	if err := plan.Close(); err != nil {
		t.Fatalf("repeated Close reported the same failure twice: %v", err)
	}
}

func TestCloseWithPopulatedMountPoint__KeepsContentAndReleasesScratch(t *testing.T) {
	plan, _ := covBAllocPlan(t)
	mountDir, sessionDir := plan.Mount, plan.sessionDir
	content := filepath.Join(mountDir, "entry")
	if err := os.WriteFile(content, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := plan.Close()
	if err == nil || !strings.Contains(err.Error(), mountDir) {
		t.Fatalf("Close with a populated mount point = %v, want the path reported", err)
	}
	if _, statErr := os.Stat(content); statErr != nil {
		t.Errorf("Close removed content under the mount point: %v", statErr)
	}
	if _, statErr := os.Stat(sessionDir); !os.IsNotExist(statErr) {
		t.Errorf("Close kept this session's scratch tree: %v", statErr)
	}
}

func TestAbortStart__JoinsCleanupFailureToTheHandshakeCause(t *testing.T) {
	cause := errors.New("ready handshake failed")
	if err := (&Plan{}).abortStart(cause); err != cause {
		t.Fatalf("abort of a clean plan = %v, want the original cause", err)
	}
	plan := &Plan{filesystem: covBProcessWorker(t, "exit 3")}
	err := plan.abortStart(cause)
	if !errors.Is(err, cause) {
		t.Errorf("abort result %v lost the handshake cause", err)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Errorf("abort result %v lost the worker's cleanup failure", err)
	}
}

func TestStartFilesystem__RefusesIncompleteOrRepeatedAllocation(t *testing.T) {
	cfg := testCfg()
	cfg.Sandbox.Mount = ""
	cfg.Sandbox.Cache = ""
	if err := (&Plan{Cfg: cfg}).StartFilesystem(context.Background()); err == nil || !strings.Contains(err.Error(), "allocate session") {
		t.Fatalf("start without mount/cache bases = %v", err)
	}
	plan, _ := covBAllocPlan(t)
	if err := plan.StartFilesystem(context.Background()); err == nil || !strings.Contains(err.Error(), "already allocated") {
		t.Fatalf("second start on one session = %v", err)
	}
}

func TestMaybeRunFilesystemWithoutFlag__Continues(t *testing.T) {
	saved := os.Args
	t.Cleanup(func() { os.Args = saved })
	os.Args = []string{"rsbx", "run", "--flag-value"}
	if MaybeRunFilesystem() {
		t.Fatal("the worker entry claimed a command line without its descriptor flag")
	}
	// A trailing flag with no value is not the private worker entry: it has
	// no descriptor to serve, so normal CLI parsing continues.
	os.Args = []string{"rsbx", filesystemFlag}
	if MaybeRunFilesystem() {
		t.Fatal("a descriptor flag without a value claimed the worker entry")
	}
}

func TestMaybeRunFilesystemInvalidDescriptor__ExitsWithUsageFailure(t *testing.T) {
	if mode := os.Getenv("RSBX_COVB_MAYBE"); mode != "" {
		switch mode {
		case "word":
			os.Args = []string{"rsbx", filesystemFlag, "not-a-number"}
		case "low":
			os.Args = []string{"rsbx", filesystemFlag, "2"}
		case "last":
			os.Args = []string{"rsbx", filesystemFlag}
		case "empty":
			os.Args = []string{"rsbx", filesystemFlag + "="}
		default:
			os.Exit(3)
		}
		MaybeRunFilesystem()
		os.Exit(0)
	}
	for _, mode := range []string{"word", "low", "empty"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=TestMaybeRunFilesystemInvalidDescriptor__ExitsWithUsageFailure")
			cmd.Env = append(os.Environ(), "RSBX_COVB_MAYBE="+mode)
			out, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 127 {
				t.Fatalf("worker entry exit = %v, want 127; output %s", err, out)
			}
			if !strings.Contains(string(out), "invalid filesystem spec descriptor") {
				t.Errorf("missing usage failure on stderr: %s", out)
			}
		})
	}
}

func TestRunFilesystemSpecErrors__ReportThemBeforeServing(t *testing.T) {
	if os.Getenv("RSBX_COVB_RUN") != "" {
		os.Args = []string{"rsbx", filesystemFlag, "3"}
		MaybeRunFilesystem()
		os.Exit(0)
	}
	plan, cfg := covBAllocPlan(t)
	resources, err := plan.filesystemResources()
	if err != nil {
		t.Fatal(err)
	}
	badConfig := *cfg
	badConfig.Local.Allow = nil
	badConfig.Local.Entry = ""
	prepared, err := json.Marshal(filesystemSpec{
		Config: badConfig, ExeDir: t.TempDir(), Mount: plan.Mount, Cache: plan.Cache,
		SessionID: plan.sessionID, Session: plan.sessionToken, Resources: resources,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, spec string }{
		{"undecodable spec", "{not json"},
		{"unauthenticated session", `{}`},
		{"missing resources", `{"session_id":"session-covb"}`},
		{"unpreparable configuration", string(prepared)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			specR, specW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			readyR, readyW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			leaseR, leaseW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := specW.WriteString(tc.spec); err != nil {
				t.Fatal(err)
			}
			if err := specW.Close(); err != nil {
				t.Fatal(err)
			}
			var stderr strings.Builder
			cmd := exec.Command(os.Args[0], "-test.run=TestRunFilesystemSpecErrors__ReportThemBeforeServing")
			cmd.Env = append(os.Environ(), "RSBX_COVB_RUN=1")
			cmd.ExtraFiles = []*os.File{specR, readyW, leaseR}
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			for _, f := range []*os.File{specR, readyW, leaseR} {
				_ = f.Close()
			}
			var status filesystemReady
			decodeErr := json.NewDecoder(readyR).Decode(&status)
			_ = readyR.Close()
			_ = leaseW.Close()
			waitErr := cmd.Wait()
			var exitErr *exec.ExitError
			if !errors.As(waitErr, &exitErr) || exitErr.ExitCode() != 127 {
				t.Fatalf("worker exit = %v, want 127; stderr %s", waitErr, stderr.String())
			}
			if decodeErr != nil {
				t.Fatalf("worker wrote no ready result: %v", decodeErr)
			}
			if status.Error == "" {
				t.Errorf("worker reported a clean start for a rejected spec (session %q)", status.SessionID)
			}
		})
	}
}

func TestSessionResourceVerify__RejectsABaseThatIsNoLongerADirectory(t *testing.T) {
	r, _ := covBNewResource(t)
	if err := os.Rename(r.Base, r.Base+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.Base, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.verify(); err == nil {
		t.Fatal("a base that became a regular file passed verification")
	}
}

func TestResolvedPath__ReportsUnresolvableInput(t *testing.T) {
	tooLong := filepath.Join(t.TempDir(), strings.Repeat("x", 300))
	if _, err := resolvedPath(tooLong); err == nil {
		t.Fatal("an overlong path resolved as if it existed")
	}
}

func TestOwnedSessionResources__RefusesEmptyAndUnresolvableBases(t *testing.T) {
	plan, cfg := covBAllocPlan(t)
	resources, err := plan.filesystemResources()
	if err != nil {
		t.Fatal(err)
	}
	good := filesystemSpec{
		Config: *cfg, Mount: plan.Mount, Cache: plan.Cache,
		SessionID: plan.sessionID, Resources: resources,
	}
	if _, err := good.ownedSessionResources(); err != nil {
		t.Fatalf("authentic spec rejected: %v", err)
	}
	empty := good
	if _, err := func() ([]sessionResource, error) { empty.Mount = ""; return empty.ownedSessionResources() }(); err == nil {
		t.Fatal("a spec with an empty mount path was accepted")
	}
	loopBase := t.TempDir()
	loop := filepath.Join(loopBase, "loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	unresolvable := good
	unresolvable.Config.Sandbox.Cache = loop
	unresolvable.Cache = filepath.Join(loop, good.SessionID)
	if _, err := unresolvable.ownedSessionResources(); err == nil {
		t.Fatal("a spec whose cache base cannot be resolved was accepted")
	}
}

func TestCloseWithUnownedScratchPath__ReportsIt(t *testing.T) {
	cfg := testCfg()
	cfg.Sandbox.Cache = t.TempDir()
	unowned := filepath.Join(cfg.Sandbox.Cache, "operator-dir")
	plan := &Plan{Cfg: cfg, sessionDir: unowned}
	err := plan.Close()
	if err == nil || !strings.Contains(err.Error(), unowned) {
		t.Fatalf("Close with an unowned scratch path = %v, want the path reported", err)
	}
}

func TestStartFilesystem__RefusesResourcesOutsideTheConfiguredBase(t *testing.T) {
	dir := t.TempDir()
	for _, helper := range []string{"rsbx-tramp", "rsbx-guard"} {
		if err := os.WriteFile(filepath.Join(dir, helper), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := testCfg()
	cfg.Sandbox.Mount = filepath.Join(dir, "mounts")
	cfg.Sandbox.Cache = filepath.Join(dir, "cache")
	plan, err := Prepare(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = plan.Close() })
	plan.sessionID = "session-covb"
	plan.Mount = filepath.Join(dir, "foreign", "session-covb")
	plan.Cache = filepath.Join(dir, "cache", "session-covb")
	if err := plan.startFilesystem(context.Background()); err == nil {
		t.Fatal("start accepted a mount path outside the configured base")
	}
}

func TestStartFilesystemWorkerExitsBeforeReady__ReportsAndCleansUp(t *testing.T) {
	dir := t.TempDir()
	for _, helper := range []string{"rsbx-tramp", "rsbx-guard"} {
		if err := os.WriteFile(filepath.Join(dir, helper), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := testCfg()
	cfg.Sandbox.Mount = filepath.Join(dir, "mounts")
	cfg.Sandbox.Cache = filepath.Join(dir, "cache")
	plan, err := Prepare(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	// The worker entry is this test binary, and the production descriptor flag
	// is not a test flag: the child exits before the ready handshake. The
	// controller must report that failure and release the session it allocated.
	err = plan.StartFilesystem(context.Background())
	if err == nil || !(strings.Contains(err.Error(), "exited before ready") || strings.Contains(err.Error(), "session-")) {
		_ = plan.Close()
		t.Fatalf("start with a worker that exited before ready = %v", err)
	}
	if plan.filesystem != nil {
		t.Error("a failed start left the worker registered on the plan")
	}
	if plan.mountDir != "" || plan.sessionDir != "" {
		t.Errorf("a failed start kept session paths %q %q", plan.mountDir, plan.sessionDir)
	}
	for _, base := range []string{cfg.Sandbox.Mount, cfg.Sandbox.Cache} {
		entries, err := os.ReadDir(base)
		if err != nil {
			t.Fatalf("configured base %s was removed: %v", base, err)
		}
		if len(entries) != 0 {
			t.Errorf("configured base %s kept %d session entries", base, len(entries))
		}
	}
}

func TestAllocateSessionScratchCreationFailure__ReportsIt(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission bits do not restrict root")
	}
	dir := t.TempDir()
	cfg := testCfg()
	cfg.Sandbox.Cache = filepath.Join(dir, "cache")
	cfg.Sandbox.Mount = filepath.Join(dir, "mounts")
	if err := os.MkdirAll(cfg.Sandbox.Cache, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfg.Sandbox.Cache, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cfg.Sandbox.Cache, 0o700) })
	plan := &Plan{Cfg: cfg}
	if err := plan.allocateSession(); err == nil {
		t.Fatal("allocation succeeded without creating a scratch directory")
	}
	entries, err := os.ReadDir(cfg.Sandbox.Mount)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("failed allocation left %d mount entries behind", len(entries))
	}
}

func TestSessionResourceVerify__ReportsAnUnresolvableBase(t *testing.T) {
	base := filepath.Join(t.TempDir(), "loop")
	if err := os.Symlink(base, base); err != nil {
		t.Fatal(err)
	}
	r := sessionResource{Base: base, Name: "session-x"}
	if _, err := r.verify(); err == nil {
		t.Fatal("a resource whose base cannot be resolved passed verification")
	}
}
