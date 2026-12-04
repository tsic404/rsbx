package fusefs

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"github.com/hanwen/go-fuse/v2/fuse"
)

type staticLocal struct{ roots []string }

func (s staticLocal) IsLocal(p string) bool {
	for _, r := range s.roots {
		if p == r || len(p) > len(r) && p[len(r)] == '/' && p[:len(r)] == r {
			return true
		}
	}
	return false
}
func (s staticLocal) Writable(string) bool { return true }
func (s staticLocal) Roots() []string      { return append([]string(nil), s.roots...) }

func TestRefreshForConfiguredGlobWithMissingDir__InstallsTreeWithoutCreatingHostDir(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "env")
	if err := os.MkdirAll(filepath.Join(env, "task"), 0o755); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(env, "task", "codex-home")
	lay := &Layout{
		Remote:       &emptyRemote{},
		Local:        staticLocal{},
		DynamicLocal: []DynamicPattern{{Glob: filepath.Join(env, "*", "codex-home")}},
		HostDirs:     map[string]bool{"/": true},
	}
	st := newMountState(lay)
	if st.err != nil {
		t.Fatal(st.err)
	}
	// The directory does not exist yet, but the configured glob covers it.
	// Refresh may install an in-memory local tree so lookups/mutations route to
	// this machine, but it must not create the host directory on disk.
	if err := st.RefreshDynamic(filepath.Join(home, "state.txt")); err != nil {
		t.Fatalf("refresh matching late tree: %v", err)
	}
	if !st.hasTree(home) {
		t.Fatal("refresh did not install matching late tree")
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Fatalf("host tree appeared before mutation: %v", err)
	}
	r := st.route(filepath.Join(home, "state.txt"))
	if r.kind != sourceHost || r.tree == nil || r.tree.prefix != home {
		t.Fatalf("route = kind=%v prefix=%v", r.kind, r.tree)
	}
	if err := os.MkdirAll(home, 0o701); err != nil {
		t.Fatal(err)
	}
	if err := st.RefreshDynamic(filepath.Join(home, "other.txt")); err != nil {
		t.Fatalf("second refresh on existing tree: %v", err)
	}
	fi, err := os.Stat(home)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o701 {
		t.Fatalf("host tree perm=%v err=%v", fi.Mode().Perm(), err)
	}
}

func TestRefreshForLateOrdinaryDirectory__InstallsTree(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "env")
	if err := os.MkdirAll(env, 0o755); err != nil {
		t.Fatal(err)
	}
	anchorResolved, err := filepath.EvalSymlinks(env)
	if err != nil {
		t.Fatal(err)
	}
	// The ordinary post-mount case: the task directory appears after the
	// worker already holds the validated boundary.
	home := filepath.Join(env, "task", "codex-home")
	lay := &Layout{
		Remote: &emptyRemote{},
		Local:  staticLocal{},
		DynamicLocal: []DynamicPattern{{
			Glob:           filepath.Join(env, "*", "codex-home"),
			Anchor:         env,
			AnchorResolved: anchorResolved,
		}},
		HostDirs: map[string]bool{"/": true},
	}
	st := newMountState(lay)
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := st.RefreshDynamic(home); err != nil {
		t.Fatalf("refresh late ordinary directory: %v", err)
	}
	if !st.hasTree(home) {
		t.Fatal("late ordinary directory was not installed")
	}
}

func TestAnchorAliasRetargetAfterValidation__KeepsOriginalAuthorizedTree(t *testing.T) {
	base := t.TempDir()
	authorized := filepath.Join(base, "authorized")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(authorized, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	if err := os.Symlink(authorized, alias); err != nil {
		t.Fatal(err)
	}
	anchorResolved, err := filepath.EvalSymlinks(alias)
	if err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(alias, "task", "codex-home")
	lay := &Layout{
		Remote: &emptyRemote{},
		Local:  staticLocal{},
		DynamicLocal: []DynamicPattern{{
			Glob:           filepath.Join(alias, "*", "codex-home"),
			Anchor:         alias,
			AnchorResolved: anchorResolved,
		}},
		HostDirs: map[string]bool{"/": true},
	}
	st := newMountState(lay)
	// Retarget the alias after the boundary was validated. The worker must keep
	// pinning the directory that was authorized, not the new target.
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, alias); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(authorized, "task", "codex-home"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(outside, "task", "codex-home"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := st.RefreshDynamic(entry); err != nil {
		t.Fatalf("refresh after alias change: %v", err)
	}
	r := st.route(entry)
	if r.kind != sourceHost || r.tree == nil || r.tree.prefix != entry {
		t.Fatalf("validated tree was not pinned: kind=%v tree=%v", r.kind, r.tree)
	}
	if err := os.WriteFile(filepath.Join(outside, "task", "codex-home", "secret"), []byte("outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.tree.lookup(filepath.Join(entry, "secret")); err == nil {
		t.Fatal("retargeted alias content leaked into the authorized tree")
	}
	if err := os.WriteFile(filepath.Join(authorized, "task", "codex-home", "local"), []byte("local\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.tree.lookup(filepath.Join(entry, "local")); err != nil {
		t.Fatalf("authorized tree stopped working after alias change: %v", err)
	}
}

func TestRefreshWithDynamicRefreshDisabled__InstallsNothingAndStaysRemote(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "env")
	home := filepath.Join(env, "task", "codex-home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	lay := &Layout{
		Remote:                &emptyRemote{},
		Local:                 staticLocal{},
		DynamicLocal:          []DynamicPattern{{Glob: filepath.Join(env, "*", "codex-home")}},
		HostDirs:              map[string]bool{"/": true},
		DisableDynamicRefresh: true,
	}
	st := newMountState(lay)
	if err := st.RefreshDynamic(filepath.Join(home, "state.txt")); err != nil {
		t.Fatalf("disabled refresh returned error: %v", err)
	}
	if st.hasTree(home) {
		t.Fatal("refresh installed despite disable")
	}
	if r := st.route(filepath.Join(home, "state.txt")); r.kind == sourceHost {
		t.Fatal("route became host despite disabled refresh")
	}
}

func TestOverlappingDynamicRules__ReadOnlyRuleWins(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "env")
	home := filepath.Join(env, "task", "codex-home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	lay := &Layout{
		Remote: &emptyRemote{},
		Local:  staticLocal{},
		DynamicLocal: []DynamicPattern{
			{Glob: filepath.Join(env, "*", "codex-home")},
			{Glob: filepath.Join(env, "*", "codex-home"), ReadOnly: true},
		},
		HostDirs: map[string]bool{"/": true},
	}
	st := newMountState(lay)
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := st.RefreshDynamic(home); err != nil {
		t.Fatalf("refresh read-only tree: %v", err)
	}
	if !st.hasTree(home) {
		t.Fatal("refresh did not install read-only tree")
	}
	r := st.route(filepath.Join(home, "x"))
	if r.kind != sourceHost || !r.readOnly {
		t.Fatalf("route readOnly=%v kind=%v", r.readOnly, r.kind)
	}
}

func TestLookupForMissingDynamicDirectory__ReturnsENOENTWithoutCreatingHostDir(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "env")
	if err := os.MkdirAll(filepath.Join(env, "task"), 0o755); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(env, "task", "codex-home")
	root, remote := sourceRoot(t, &Layout{
		DynamicLocal: []DynamicPattern{{Glob: filepath.Join(env, "*", "codex-home"), Anchor: env}},
		HostDirs:     map[string]bool{"/": true},
	})
	if err := os.MkdirAll(remote.host(filepath.Join(env, "task")), 0o755); err != nil {
		t.Fatal(err)
	}
	task, _ := lookupNode(t, root, filepath.Join(env, "task"))
	var out fuse.EntryOut
	_, errno := task.Lookup(context.Background(), "codex-home", &out)
	if errno != syscall.ENOENT {
		t.Fatalf("lookup errno = %v, want ENOENT", errno)
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Fatalf("lookup created missing host dir: %v", err)
	}
}

func TestMkdirOfDynamicRoot__UsesRequestMode(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "env")
	if err := os.MkdirAll(filepath.Join(env, "task"), 0o755); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(env, "task", "codex-home")
	root, remote := sourceRoot(t, &Layout{
		DynamicLocal: []DynamicPattern{{Glob: filepath.Join(env, "*", "codex-home"), Anchor: env}},
		HostDirs:     map[string]bool{"/": true},
	})
	if err := os.MkdirAll(remote.host(filepath.Join(env, "task")), 0o755); err != nil {
		t.Fatal(err)
	}
	task, _ := lookupNode(t, root, filepath.Join(env, "task"))
	var out fuse.EntryOut
	if _, errno := task.Mkdir(context.Background(), "codex-home", 0o701, &out); errno != 0 {
		t.Fatalf("mkdir codex-home: %v", errno)
	}
	fi, err := os.Stat(home)
	if err != nil {
		t.Fatalf("stat host dir: %v", err)
	}
	if fi.Mode().Perm() != 0o701 {
		t.Fatalf("mode = %o, want 0701", fi.Mode().Perm())
	}
}

func TestMkdirOfExistingDynamicRoot__ReturnsEEXIST(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "env")
	home := filepath.Join(env, "task", "codex-home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	root, remote := sourceRoot(t, &Layout{
		DynamicLocal: []DynamicPattern{{Glob: filepath.Join(env, "*", "codex-home"), Anchor: env}},
		HostDirs:     map[string]bool{"/": true},
	})
	if err := os.MkdirAll(remote.host(filepath.Join(env, "task")), 0o755); err != nil {
		t.Fatal(err)
	}
	task, _ := lookupNode(t, root, filepath.Join(env, "task"))
	var out fuse.EntryOut
	if _, errno := task.Mkdir(context.Background(), "codex-home", 0o755, &out); errno != syscall.EEXIST {
		t.Fatalf("mkdir errno = %v, want EEXIST", errno)
	}
}

func TestDynamicMatchSymlinkedOutsideAnchor__RefreshFailsAndLeavesOutsideUntouched(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "env")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(env, "task"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(env, "task", "codex-home")); err != nil {
		t.Fatal(err)
	}
	lay := &Layout{
		Remote:       &emptyRemote{},
		Local:        staticLocal{},
		DynamicLocal: []DynamicPattern{{Glob: filepath.Join(env, "*", "codex-home"), Anchor: env}},
		HostDirs:     map[string]bool{"/": true},
	}
	st := newMountState(lay)
	if err := st.RefreshDynamic(filepath.Join(env, "task", "codex-home", "state.txt")); err == nil {
		t.Fatal("refresh accepted symlink outside anchor")
	}
	if _, err := os.Stat(filepath.Join(outside, "state.txt")); !os.IsNotExist(err) {
		t.Fatalf("outside tree modified: %v", err)
	}
}

func TestConfiguredSymlinkedAnchor__RefreshesAndRoutesHost(t *testing.T) {
	base := t.TempDir()
	realEnv := filepath.Join(base, "real-env")
	linkEnv := filepath.Join(base, "env")
	if err := os.MkdirAll(filepath.Join(realEnv, "task"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realEnv, linkEnv); err != nil {
		t.Fatal(err)
	}
	// The configured anchor may itself be a symlink: it is the authorization.
	// A symlink inside the dynamically matched suffix, however, must not become
	// extra authorization.
	if err := os.MkdirAll(filepath.Join(realEnv, "task", "codex-home"), 0o755); err != nil {
		t.Fatal(err)
	}
	lay := &Layout{
		Remote:       &emptyRemote{},
		Local:        staticLocal{},
		DynamicLocal: []DynamicPattern{{Glob: filepath.Join(linkEnv, "*", "codex-home"), Anchor: linkEnv}},
		HostDirs:     map[string]bool{"/": true},
	}
	st := newMountState(lay)
	if err := st.RefreshDynamic(filepath.Join(linkEnv, "task", "codex-home", "state.txt")); err != nil {
		t.Fatalf("refresh through configured symlinked anchor: %v", err)
	}
	if r := st.route(filepath.Join(linkEnv, "task", "codex-home", "state.txt")); r.kind != sourceHost {
		t.Fatalf("route after refresh = %v, want host", r.kind)
	}
}

func TestRenameDuringConcurrentRefresh__SucceedsRepeatedly(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "env")
	taskDir := filepath.Join(env, "task")
	if err := os.MkdirAll(filepath.Join(taskDir, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	root, _ := sourceRoot(t, &Layout{
		Local:        staticLocal{roots: []string{taskDir}},
		DynamicLocal: []DynamicPattern{{Glob: filepath.Join(env, "*", "codex-home"), Anchor: env}},
		HostDirs:     map[string]bool{"/": true},
	})
	task, _ := lookupNode(t, root, taskDir)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_ = root.state.RefreshDynamic(filepath.Join(env, fmt.Sprintf("t%d", i), "codex-home", "x"))
		}
	}()
	for i := 0; i < 100; i++ {
		if errno := task.Rename(context.Background(), "a", task.EmbeddedInode(), "b", 0); errno != 0 {
			t.Fatalf("rename a->b: %v", errno)
		}
		if errno := task.Rename(context.Background(), "b", task.EmbeddedInode(), "a", 0); errno != 0 {
			t.Fatalf("rename b->a: %v", errno)
		}
	}
	close(stop)
	<-done
}

// A matched rule whose anchor cannot be resolved must answer from this machine.
// The daemon's same-named tree is the wrong content, so serving it would move
// the name to the other side; the zero cache timeout must also let a late
// anchor be re-evaluated on the next lookup.
func TestDynamicMatchWithMissingAnchor__StaysLocalAndRechecksLater(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "env")
	if err := os.MkdirAll(env, 0o755); err != nil {
		t.Fatal(err)
	}
	anchor := filepath.Join(env, "late")
	root, remote := sourceRoot(t, &Layout{
		DynamicLocal: []DynamicPattern{{Glob: filepath.Join(anchor, "*", "codex-home"), Anchor: anchor}},
		HostDirs:     map[string]bool{"/": true},
	})
	// The daemon has a same-named tree. A fallthrough would answer with it.
	decoy := remote.host(filepath.Join(anchor, "a", "codex-home"))
	if err := os.MkdirAll(decoy, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(decoy, "state.txt"), []byte("REMOTE"), 0o600); err != nil {
		t.Fatal(err)
	}
	parent, _ := lookupNode(t, root, filepath.Join(anchor, "a"))
	var out fuse.EntryOut
	if in, errno := parent.Lookup(context.Background(), "codex-home", &out); errno != syscall.ENOENT {
		t.Fatalf("lookup errno = %v (inode %v), want local ENOENT; the daemon's copy was served", errno, in)
	}
	if _, err := os.Stat(anchor); !os.IsNotExist(err) {
		t.Fatalf("lookup created the missing anchor: %v", err)
	}
	// A late anchor is re-evaluated: the same lookup now succeeds locally.
	home := filepath.Join(anchor, "a", "codex-home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "state.txt"), []byte("LOCAL"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, errno := parent.Lookup(context.Background(), "codex-home", &out); errno != 0 {
		t.Fatalf("late anchor lookup errno = %v, want success", errno)
	}
}

// Every create walks the missing suffix through ensureParent. The walk rebinds
// its descriptor, so the final one has to be released on every exit path; a
// leak would accumulate until the session hits EMFILE.
func TestRepeatedLocalCreate__ReleasesParentDescriptors(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "env")
	home := filepath.Join(env, "task", "codex-home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	tree := openLocalTreeRelative(env, "task/codex-home", home, false)
	if tree.err != nil {
		t.Fatal(tree.err)
	}
	count := func() int {
		ents, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Skip("/proc/self/fd is unavailable")
		}
		return len(ents)
	}
	before := count()
	for i := 0; i < 200; i++ {
		f, _, err := tree.create(fmt.Sprintf("d%d/e%d/f", i, i), uint32(os.O_CREATE|os.O_RDWR), 0o600, nil)
		if err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
		f.Close()
	}
	if after := count(); after > before+8 {
		t.Fatalf("descriptors grew from %d to %d: ensureParent leaked", before, after)
	}
}

// The permission of a published tree is fixed by the rule that selected it. A
// second install of the same prefix must not rewrite the field a concurrent
// reader may already hold through route().
func TestConcurrentRefreshAndCreateOnSamePrefix__CompletesWithoutFailure(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "env")
	home := filepath.Join(env, "task", "codex-home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	root, _ := sourceRoot(t, &Layout{
		DynamicLocal: []DynamicPattern{{Glob: filepath.Join(env, "*", "codex-home"), Anchor: env}},
		HostDirs:     map[string]bool{"/": true},
	})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_ = root.state.RefreshDynamic(filepath.Join(home, "state.txt"))
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 100; j++ {
			r := root.state.route(filepath.Join(home, "work.txt"))
			if r.tree == nil {
				continue
			}
			if f, _, err := r.tree.create("work.txt", uint32(os.O_CREATE|os.O_RDWR), 0o600, nil); err == nil {
				f.Close()
			}
		}
	}()
	wg.Wait()
}
