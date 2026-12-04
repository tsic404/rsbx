package fusefs

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/hanwen/go-fuse/v2/fuse"
	"golang.org/x/sys/unix"

	"rsbx/internal/proto"
)

func lookupChild(t *testing.T, parent *Node, name string) (*Node, fuse.EntryOut, syscall.Errno) {
	t.Helper()
	node := parent
	var out fuse.EntryOut
	for _, part := range strings.Split(strings.TrimPrefix(filepath.Clean(name), "/"), "/") {
		if part == "" {
			continue
		}
		out = fuse.EntryOut{}
		in, errno := node.Lookup(context.Background(), part, &out)
		if errno != 0 {
			return nil, fuse.EntryOut{}, errno
		}
		node.AddChild(part, in, true)
		node = in.Operations().(*Node)
	}
	return node, out, 0
}

func listedNames(t *testing.T, node *Node) map[string]bool {
	t.Helper()
	stream, errno := node.Readdir(context.Background())
	if errno != 0 {
		t.Fatalf("readdir %s: %v", node.currentPath(), errno)
	}
	defer stream.Close()
	names := map[string]bool{}
	for stream.HasNext() {
		entry, errno := stream.Next()
		if errno != 0 {
			t.Fatalf("readdir entry: %v", errno)
		}
		names[entry.Name] = true
	}
	return names
}

// listedMode reports the mode loadEntries actually hands to the kernel, which
// Node.Readdir reduces to the file type.
func listedMode(t *testing.T, node *Node, name string) (uint32, bool) {
	t.Helper()
	f, _, errno := node.OpendirHandle(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatalf("opendir %s: %v", node.currentPath(), errno)
	}
	h := f.(*handle)
	defer h.Release(context.Background())
	if errno := h.loadEntries(); errno != 0 {
		t.Fatalf("load entries: %v", errno)
	}
	for _, entry := range h.ents {
		if entry.Name == name {
			return entry.Mode, true
		}
	}
	return 0, false
}

func dynamicTreeState(t *testing.T, root *Node, prefix string) *localTree {
	t.Helper()
	root.state.mu.Lock()
	defer root.state.mu.Unlock()
	for _, tree := range root.state.trees {
		if tree.prefix == prefix {
			return tree
		}
	}
	return nil
}

func dynamicLayout(env string) *Layout {
	return &Layout{
		DynamicLocal: []DynamicPattern{{Glob: filepath.Join(env, "*", "codex-home"), Anchor: env}},
		HostDirs:     map[string]bool{"/": true},
	}
}

// installDynamicRoot prepares one dynamic tree in either pin state. existing
// means the host directory was already there when the rule was first applied,
// so the old implementation pinned the root inode itself; otherwise the tree is
// installed with a missing root and the directory is created afterwards.
func installDynamicRoot(t *testing.T, root *Node, remote *mappedRemote, env, home string, existing bool) *Node {
	t.Helper()
	if err := os.MkdirAll(remote.host(filepath.Join(env, "task")), 0o755); err != nil {
		t.Fatal(err)
	}
	if existing {
		if err := os.MkdirAll(home, 0o711); err != nil {
			t.Fatal(err)
		}
	}
	task, _, errno := lookupChild(t, root, filepath.Join(env, "task"))
	if errno != 0 {
		t.Fatalf("lookup task: %v", errno)
	}
	if existing {
		if _, _, errno := lookupChild(t, task, "codex-home"); errno != 0 {
			t.Fatalf("lookup existing home: %v", errno)
		}
	} else {
		var out fuse.EntryOut
		if _, errno := task.Mkdir(context.Background(), "codex-home", 0o711, &out); errno != 0 {
			t.Fatalf("mkdir home: %v", errno)
		}
		if _, _, errno := lookupChild(t, task, "codex-home"); errno != 0 {
			t.Fatalf("lookup created home: %v", errno)
		}
	}
	tree := dynamicTreeState(t, root, home)
	if tree == nil {
		t.Fatalf("dynamic tree %s was not installed", home)
	}
	if tree.relative == "" || tree.relative == "." {
		t.Fatalf("tree root is pinned in its own descriptor: relative=%q", tree.relative)
	}
	return task
}

func TestDeletedDynamicRootInBothPinStates__VanishesAndRebuildsWithRequestedMode(t *testing.T) {
	for _, existing := range []bool{true, false} {
		name := "created-after-first-lookup"
		if existing {
			name = "existed-before-first-lookup"
		}
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			env := filepath.Join(base, "env")
			home := filepath.Join(env, "task", "codex-home")
			root, remote := sourceRoot(t, dynamicLayout(env))
			task := installDynamicRoot(t, root, remote, env, home, existing)
			node, _, errno := lookupChild(t, task, "codex-home")
			if errno != 0 {
				t.Fatalf("lookup home: %v", errno)
			}

			// The directory disappears behind the view. The next stat must not
			// answer from the removed inode with nlink zero, and the parent
			// listing must not keep the name from its stale overlay.
			if err := os.RemoveAll(home); err != nil {
				t.Fatal(err)
			}
			var out fuse.EntryOut
			if _, errno := task.Lookup(context.Background(), "codex-home", &out); errno != syscall.ENOENT {
				t.Fatalf("lookup after delete = %v, want ENOENT", errno)
			}
			var attr fuse.AttrOut
			if errno := node.Getattr(context.Background(), nil, &attr); errno != syscall.ENOENT {
				t.Fatalf("stat after delete = %v (nlink %d), want ENOENT", errno, attr.Nlink)
			}
			if names := listedNames(t, task); names["codex-home"] {
				t.Fatal("parent listing kept a deleted local tree")
			}

			// An explicit mkdir recreates the root locally with the requested
			// mode, and the next lookup answers immediately.
			// 0703 keeps a bit an ordinary 022 umask would clear, so an exact
			// readback proves the tree rebuild is not filtered by the worker's
			// own mask.
			if _, errno := task.Mkdir(context.Background(), "codex-home", 0o703, &out); errno != 0 {
				t.Fatalf("recreate after delete: %v", errno)
			}
			fi, err := os.Stat(home)
			if err != nil {
				t.Fatalf("recreated root: %v", err)
			}
			if fi.Mode().Perm() != 0o703 {
				t.Fatalf("recreated mode = %o, want 0703", fi.Mode().Perm())
			}
			if _, _, errno := lookupChild(t, task, "codex-home"); errno != 0 {
				t.Fatalf("lookup recreated root: %v", errno)
			}
			if mode, ok := listedMode(t, task, "codex-home"); !ok || mode&0o777 != 0o703 {
				t.Fatalf("listing mode = %o (present=%v), want local 0703", mode&0o777, ok)
			}
		})
	}
}

// A local root that disappears must stay local-shadowed: the daemon may still
// have the same name, but neither lookup nor a directory listing may reveal it.
func TestDeletedDynamicRootOverDaemonCopy__ShadowsRemoteAndStaysEmpty(t *testing.T) {
	for _, existing := range []bool{true, false} {
		name := "created-after-first-lookup"
		if existing {
			name = "existed-before-first-lookup"
		}
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			env := filepath.Join(base, "env")
			home := filepath.Join(env, "task", "codex-home")
			root, remote := sourceRoot(t, dynamicLayout(env))
			task := installDynamicRoot(t, root, remote, env, home, existing)
			// The daemon keeps its own copy with a marker the local tree does
			// not have.
			daemonFile(t, remote, filepath.Join(home, "remote-only"), []byte("REMOTE"), 0o600)

			if err := os.RemoveAll(home); err != nil {
				t.Fatal(err)
			}
			remote.calls = nil
			var out fuse.EntryOut
			if _, errno := task.Lookup(context.Background(), "codex-home", &out); errno != syscall.ENOENT {
				t.Fatalf("lookup deleted local root = %v, want ENOENT", errno)
			}
			if names := listedNames(t, task); names["codex-home"] {
				t.Fatal("daemon's copy appeared in the parent listing")
			}
			for _, call := range remote.calls {
				if call.Path == home || strings.HasPrefix(call.Path, home+"/") {
					t.Fatalf("local shadowed name reached the daemon: %+v", call)
				}
			}

			if _, errno := task.Mkdir(context.Background(), "codex-home", 0o705, &out); errno != 0 {
				t.Fatalf("recreate local root: %v", errno)
			}
			recreated, _, errno := lookupChild(t, task, "codex-home")
			if errno != 0 {
				t.Fatalf("lookup recreated root: %v", errno)
			}
			if names := listedNames(t, recreated); len(names) != 0 {
				t.Fatalf("recreated local root listed daemon content: %v", names)
			}
			if _, _, errno := lookupChild(t, recreated, "remote-only"); errno != syscall.ENOENT {
				t.Fatalf("recreated local root served the daemon marker: %v", errno)
			}
			if mode, ok := listedMode(t, task, "codex-home"); !ok || mode&0o777 != 0o705 {
				t.Fatalf("listing mode = %o (present=%v), want local 0705", mode&0o777, ok)
			}
		})
	}
}

// The overlay entry must carry the host's current attributes, not the mode it
// had when the tree was compiled.
func TestParentListingOfDynamicRoot__ShowsCurrentHostModeAndHidesDaemonCopy(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "env")
	home := filepath.Join(env, "task", "codex-home")
	root, remote := sourceRoot(t, dynamicLayout(env))
	task := installDynamicRoot(t, root, remote, env, home, true)
	daemonFile(t, remote, filepath.Join(home, "remote-only"), []byte("REMOTE"), 0o644)
	if err := os.Chmod(home, 0o711); err != nil {
		t.Fatal(err)
	}
	names := listedNames(t, task)
	if !names["codex-home"] {
		t.Fatal("existing local tree missing from the listing")
	}
	if names["remote-only"] {
		t.Fatal("daemon copy leaked into the parent listing")
	}
	if mode, ok := listedMode(t, task, "codex-home"); !ok || mode&0o777 != 0o711 {
		t.Fatalf("listing mode = %o (present=%v), want current local 0711", mode&0o777, ok)
	}
}

func TestDynamicRootMutationsAndAncestors__FollowLocalDirectoryRules(t *testing.T) {
	for _, existing := range []bool{true, false} {
		name := "created-after-first-lookup"
		if existing {
			name = "existed-before-first-lookup"
		}
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			env := filepath.Join(base, "env")
			home := filepath.Join(env, "task", "codex-home")
			root, remote := sourceRoot(t, dynamicLayout(env))
			task := installDynamicRoot(t, root, remote, env, home, existing)
			if err := os.WriteFile(filepath.Join(home, "state.txt"), []byte("LOCAL"), 0o600); err != nil {
				t.Fatal(err)
			}
			daemonFile(t, remote, filepath.Join(home, "state.txt"), []byte("REMOTE"), 0o600)

			if errno := task.Unlink(context.Background(), "codex-home"); errno != syscall.EISDIR {
				t.Fatalf("unlink tree root = %v, want EISDIR", errno)
			}
			if errno := task.Rmdir(context.Background(), "codex-home"); errno != syscall.ENOTEMPTY {
				t.Fatalf("rmdir non-empty tree root = %v, want ENOTEMPTY", errno)
			}
			if _, err := os.Stat(home); err != nil {
				t.Fatalf("failed rmdir changed the host tree: %v", err)
			}
			if err := os.Remove(filepath.Join(home, "state.txt")); err != nil {
				t.Fatal(err)
			}
			if errno := task.Rmdir(context.Background(), "codex-home"); errno != 0 {
				t.Fatalf("rmdir empty tree root: %v", errno)
			}
			if _, err := os.Stat(home); !os.IsNotExist(err) {
				t.Fatalf("host tree survived rmdir: %v", err)
			}
			var out fuse.EntryOut
			if _, errno := task.Lookup(context.Background(), "codex-home", &out); errno != syscall.ENOENT {
				t.Fatalf("lookup removed root = %v, want ENOENT", errno)
			}
			if names := listedNames(t, task); names["codex-home"] {
				t.Fatal("removed local root resurfaced from the daemon")
			}
			if _, errno := task.Mkdir(context.Background(), "codex-home", 0o701, &out); errno != 0 {
				t.Fatalf("mkdir after rmdir: %v", errno)
			}
			homeNode, _, errno := lookupChild(t, task, "codex-home")
			if errno != 0 {
				t.Fatalf("lookup rebuilt root: %v", errno)
			}
			if errno := task.Rename(context.Background(), "codex-home", task.EmbeddedInode(), "renamed", 0); errno != syscall.EXDEV {
				t.Fatalf("rename tree root = %v, want EXDEV", errno)
			}
			if _, err := os.Stat(filepath.Join(home, "..", "renamed")); !os.IsNotExist(err) {
				t.Fatalf("root rename moved the local tree: %v", err)
			}
			if _, err := os.Stat(filepath.Join(remote.host(filepath.Join(env, "task")), "renamed")); !os.IsNotExist(err) {
				t.Fatalf("root rename moved the daemon tree: %v", err)
			}

			// A rename inside the tree stays local.
			if err := os.WriteFile(filepath.Join(home, "a.txt"), []byte("local"), 0o600); err != nil {
				t.Fatal(err)
			}
			if errno := homeNode.Rename(context.Background(), "a.txt", homeNode.EmbeddedInode(), "b.txt", 0); errno != 0 {
				t.Fatalf("rename inside tree: %v", errno)
			}
			if _, err := os.Stat(filepath.Join(home, "b.txt")); err != nil {
				t.Fatalf("in-tree rename did not land locally: %v", err)
			}
			if _, err := os.Stat(filepath.Join(remote.host(home), "b.txt")); !os.IsNotExist(err) {
				t.Fatalf("in-tree rename reached the daemon: %v", err)
			}
			// Cross-source rename remains EXDEV.
			if errno := homeNode.Rename(context.Background(), "b.txt", task.EmbeddedInode(), "outside.txt", 0); errno != syscall.EXDEV {
				t.Fatalf("cross-source rename = %v, want EXDEV", errno)
			}

			// The structural ancestors of a local tree are read-only union
			// nodes, never local directories a caller may remove.
			envNode, _, errno := lookupChild(t, root, env)
			if errno != 0 {
				t.Fatalf("lookup env: %v", errno)
			}
			if errno := envNode.Unlink(context.Background(), "task"); errno != syscall.EROFS {
				t.Fatalf("unlink local ancestor = %v, want EROFS", errno)
			}
			if errno := envNode.Rmdir(context.Background(), "task"); errno != syscall.EROFS {
				t.Fatalf("rmdir local ancestor = %v, want EROFS", errno)
			}
		})
	}
}

// A rename whose source or target matches an uninstalled dynamic tree must
// install that tree before routing, or the daemon receives a path the
// configuration says belongs to this machine.
func TestRenameTouchingUninstalledDynamicTree__ReturnsEXDEVWithoutDaemonRename(t *testing.T) {
	t.Run("source", func(t *testing.T) {
		base := t.TempDir()
		env := filepath.Join(base, "env")
		home := filepath.Join(env, "task", "codex-home")
		root, remote := sourceRoot(t, dynamicLayout(env))
		daemonFile(t, remote, filepath.Join(home, "remote-only"), []byte("REMOTE"), 0o644)
		task, _, errno := lookupChild(t, root, filepath.Join(env, "task"))
		if errno != 0 {
			t.Fatalf("lookup task: %v", errno)
		}
		remote.calls = nil
		if errno := task.Rename(context.Background(), "codex-home", task.EmbeddedInode(), "moved", 0); errno != syscall.EXDEV {
			t.Fatalf("rename uninstalled local source = %v, want EXDEV", errno)
		}
		for _, call := range remote.calls {
			if call.Op == proto.FxRename {
				t.Fatalf("rename reached the daemon: %+v", call)
			}
		}
		if _, err := os.Stat(remote.host(filepath.Join(home, "remote-only"))); err != nil {
			t.Fatalf("daemon source changed: %v", err)
		}
	})
	t.Run("target", func(t *testing.T) {
		base := t.TempDir()
		env := filepath.Join(base, "env")
		home := filepath.Join(env, "task", "codex-home")
		root, remote := sourceRoot(t, dynamicLayout(env))
		daemonFile(t, remote, filepath.Join(env, "task", "victim"), []byte("REMOTE"), 0o644)
		task, _, errno := lookupChild(t, root, filepath.Join(env, "task"))
		if errno != 0 {
			t.Fatalf("lookup task: %v", errno)
		}
		remote.calls = nil
		if errno := task.Rename(context.Background(), "victim", task.EmbeddedInode(), "codex-home", 0); errno != syscall.EXDEV {
			t.Fatalf("rename onto uninstalled local target = %v, want EXDEV", errno)
		}
		for _, call := range remote.calls {
			if call.Op == proto.FxRename {
				t.Fatalf("rename reached the daemon: %+v", call)
			}
		}
		if _, err := os.Stat(remote.host(filepath.Join(env, "task", "victim"))); err != nil {
			t.Fatalf("daemon source disappeared: %v", err)
		}
		if _, err := os.Stat(remote.host(home)); !os.IsNotExist(err) {
			t.Fatalf("daemon received the local target: %v", err)
		}
	})
}

// A glob match that existed when the session was allocated arrives at the
// worker as an exact root, not through the runtime refresh path. It must still
// be addressed by name: the rule, not the inode seen at allocation, is the
// grant, so a delete and a local mkdir rebuild keep working for the rest of the
// mount.
func TestAllocationTimeGlobRoot__FollowsNameEntrySemanticsNotPinnedInode(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "env")
	home := filepath.Join(env, "task", "codex-home")
	if err := os.MkdirAll(home, 0o711); err != nil {
		t.Fatal(err)
	}
	lay := &Layout{
		Local:        staticLocal{roots: []string{home}},
		GlobRoots:    []string{home},
		DynamicLocal: []DynamicPattern{{Glob: filepath.Join(env, "*", "codex-home"), Anchor: env}},
		HostDirs:     map[string]bool{"/": true},
	}
	root, remote := sourceRoot(t, lay)
	daemonFile(t, remote, filepath.Join(home, "remote-only"), []byte("REMOTE"), 0o644)
	task, _, errno := lookupChild(t, root, filepath.Join(env, "task"))
	if errno != 0 {
		t.Fatalf("lookup task: %v", errno)
	}
	tree := dynamicTreeState(t, root, home)
	if tree == nil {
		t.Fatalf("allocation-time root %s was not installed", home)
	}
	if tree.relative != "codex-home" {
		t.Fatalf("allocation-time root is pinned in its own descriptor: relative=%q", tree.relative)
	}
	node, _, errno := lookupChild(t, task, "codex-home")
	if errno != 0 {
		t.Fatalf("lookup home: %v", errno)
	}

	// The local copy disappears while the daemon still has one. Lookup, stat
	// and the parent listing must all answer from the name's absence, not from
	// the inode that existed at allocation.
	if err := os.RemoveAll(home); err != nil {
		t.Fatal(err)
	}
	var out fuse.EntryOut
	if _, errno := task.Lookup(context.Background(), "codex-home", &out); errno != syscall.ENOENT {
		t.Fatalf("lookup after delete = %v, want ENOENT", errno)
	}
	var attr fuse.AttrOut
	if errno := node.Getattr(context.Background(), nil, &attr); errno != syscall.ENOENT {
		t.Fatalf("stat after delete = %v (nlink %d), want ENOENT", errno, attr.Nlink)
	}
	if names := listedNames(t, task); names["codex-home"] || names["remote-only"] {
		t.Fatalf("parent listing leaked the removed allocation-time root: %v", names)
	}

	// An empty root can be removed through the mount, and mkdir rebuilds it on
	// this machine with the requested mode.
	if _, errno := task.Mkdir(context.Background(), "codex-home", 0o700, &out); errno != 0 {
		t.Fatalf("mkdir empty root: %v", errno)
	}
	if errno := task.Rmdir(context.Background(), "codex-home"); errno != 0 {
		t.Fatalf("rmdir empty allocation-time root: %v", errno)
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Fatalf("host root survived rmdir: %v", err)
	}
	if _, errno := task.Lookup(context.Background(), "codex-home", &out); errno != syscall.ENOENT {
		t.Fatalf("lookup removed root = %v, want ENOENT", errno)
	}
	if _, errno := task.Mkdir(context.Background(), "codex-home", 0o703, &out); errno != 0 {
		t.Fatalf("rebuild allocation-time root: %v", errno)
	}
	fi, err := os.Stat(home)
	if err != nil || fi.Mode().Perm() != 0o703 {
		t.Fatalf("rebuilt mode=%v err=%v, want 0703", fi.Mode().Perm(), err)
	}
	if mode, ok := listedMode(t, task, "codex-home"); !ok || mode&0o777 != 0o703 {
		t.Fatalf("listing mode = %o (present=%v), want local 0703", mode&0o777, ok)
	}
	if _, _, errno := lookupChild(t, task, "codex-home"); errno != 0 {
		t.Fatalf("lookup rebuilt root: %v", errno)
	}
	if errno := task.Rename(context.Background(), "codex-home", task.EmbeddedInode(), "renamed", 0); errno != syscall.EXDEV {
		t.Fatalf("rename allocation-time root = %v, want EXDEV", errno)
	}
}

// A dynamic name must be filtered before any lookup installs its tree. The
// daemon may list a same-named entry, but when the rule declares the name local
// and the local side does not have it, neither the listing nor the retained
// prefill may advertise the daemon's copy. Local presence must win with local
// attributes.
func TestUninstalledDynamicRootWithRefresh__IsHiddenUntilLocalDirectoryExists(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		name := "refresh"
		if disabled {
			name = "refresh-disabled"
		}
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			env := filepath.Join(base, "env")
			home := filepath.Join(env, "task", "codex-home")
			lay := dynamicLayout(env)
			lay.DisableDynamicRefresh = disabled
			root, remote := sourceRoot(t, lay)
			daemonFile(t, remote, filepath.Join(home, "remote-only"), []byte("REMOTE"), 0o644)
			task, _, errno := lookupChild(t, root, filepath.Join(env, "task"))
			if errno != 0 {
				t.Fatalf("lookup task: %v", errno)
			}

			names := listedNames(t, task)
			if disabled {
				// The test hook keeps the daemon authoritative; this is the
				// negative control that proves the filtered case above comes
				// from the refresh path.
				if !names["codex-home"] {
					t.Fatalf("disabled refresh should list the daemon name: %v", names)
				}
				node, _, errno := lookupChild(t, task, "codex-home")
				if errno != 0 || node.src.kind != sourceRemote {
					t.Fatalf("disabled refresh lookup = %v kind=%v, want remote", errno, node.src.kind)
				}
				return
			}

			if names["codex-home"] {
				t.Fatalf("listing exposed a local name with no local backing: %v", names)
			}
			if _, ok := root.state.retainedResolve(home); ok {
				t.Fatal("listing prefilled the daemon's attributes for a local name")
			}
			var out fuse.EntryOut
			if _, errno := task.Lookup(context.Background(), "codex-home", &out); errno != syscall.ENOENT {
				t.Fatalf("lookup uninstalled local root = %v, want ENOENT", errno)
			}
			if err := os.MkdirAll(home, 0o711); err != nil {
				t.Fatal(err)
			}
			if mode, ok := listedMode(t, task, "codex-home"); !ok || mode&0o777 != 0o711 {
				t.Fatalf("listing mode = %o (present=%v), want local 0711", mode&0o777, ok)
			}
			if names := listedNames(t, task); names["remote-only"] {
				t.Fatalf("daemon content appeared under the local root: %v", names)
			}
		})
	}
}

// A prefix a literal entry names keeps serving the directory it was validated
// against, even when a glob also matches it. The glob must not turn the literal
// tree into a name: replacing the host path must not redirect this session's
// reads, and the replaced directory's content is never served.
func TestLiteralRootAlsoMatchedByGlob__KeepsPinnedInodeAndRejectsReplacement(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "env")
	home := filepath.Join(env, "task", "codex-home")
	if err := os.MkdirAll(home, 0o711); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "which"), []byte("ORIGINAL"), 0o600); err != nil {
		t.Fatal(err)
	}
	lay := &Layout{
		// The literal entry is validated against this inode; the glob below
		// covers the same name, and the two are merged into the same prefix.
		Local:        staticLocal{roots: []string{home}},
		DynamicLocal: []DynamicPattern{{Glob: filepath.Join(env, "*", "codex-home"), Anchor: env}},
		HostDirs:     map[string]bool{"/": true},
	}
	root, _ := sourceRoot(t, lay)
	task, _, errno := lookupChild(t, root, filepath.Join(env, "task"))
	if errno != 0 {
		t.Fatalf("lookup task: %v", errno)
	}
	tree := dynamicTreeState(t, root, home)
	if tree == nil {
		t.Fatalf("literal root %s was not installed", home)
	}
	if tree.relative != "" && tree.relative != "." {
		t.Fatalf("literal root lost its pinned inode: relative=%q", tree.relative)
	}
	node, _, errno := lookupChild(t, task, "codex-home")
	if errno != 0 {
		t.Fatalf("lookup home: %v", errno)
	}

	// Replace the name on this machine: remove the validated directory and
	// put a different one in its place.
	if err := os.RemoveAll(home); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(home, 0o711); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "which"), []byte("REPLACED"), 0o600); err != nil {
		t.Fatal(err)
	}

	// The pinned tree keeps answering for the inode it was validated against.
	// Removing the directory took its children with it, so the name is gone;
	// what must never happen is serving the replacement directory's content.
	var attr fuse.AttrOut
	if errno := node.Getattr(context.Background(), nil, &attr); errno != 0 {
		t.Fatalf("stat pinned literal root: %v", errno)
	}
	var out fuse.EntryOut
	if _, errno := task.Lookup(context.Background(), "codex-home", &out); errno != 0 {
		t.Fatalf("literal root stopped resolving after replacement: %v", errno)
	}
	if _, _, errno := lookupChild(t, task, "codex-home/which"); errno == 0 {
		t.Fatalf("literal root served the replacement directory's content")
	}
}

// Mkdir must not depend on read permission for the mode it just created. A
// non-privileged worker creating 0300 used to open the new directory read-only
// to correct the mode, fail EACCES, and leave the directory behind.
func TestMkdirWithNoReadBitsInDynamicAndLocalTrees__CreatesWithExactMode(t *testing.T) {
	t.Run("dynamic-root", func(t *testing.T) {
		base := t.TempDir()
		env := filepath.Join(base, "env")
		home := filepath.Join(env, "task", "codex-home")
		root, remote := sourceRoot(t, dynamicLayout(env))
		daemonFile(t, remote, filepath.Join(env, "task", "keep.txt"), []byte("keep"), 0o644)
		task, _, errno := lookupChild(t, root, filepath.Join(env, "task"))
		if errno != 0 {
			t.Fatalf("lookup task: %v", errno)
		}
		var out fuse.EntryOut
		if _, errno := task.Mkdir(context.Background(), "codex-home", 0o300, &out); errno != 0 {
			t.Fatalf("mkdir dynamic root 0300: %v", errno)
		}
		fi, err := os.Stat(home)
		if err != nil || fi.Mode().Perm() != 0o300 {
			t.Fatalf("dynamic root mode=%v err=%v, want 0300", fi.Mode().Perm(), err)
		}
		if _, _, errno := lookupChild(t, task, "codex-home"); errno != 0 {
			t.Fatalf("lookup recreated dynamic root: %v", errno)
		}
	})
	t.Run("ordinary-local-subdir", func(t *testing.T) {
		dir := t.TempDir()
		root, _ := sourceRoot(t, &Layout{Local: staticLocal{roots: []string{dir}}, HostDirs: map[string]bool{"/": true}})
		parent, _, errno := lookupChild(t, root, dir)
		if errno != 0 {
			t.Fatalf("lookup local tree: %v", errno)
		}
		var out fuse.EntryOut
		if _, errno := parent.Mkdir(context.Background(), "noread", 0o300, &out); errno != 0 {
			t.Fatalf("mkdir 0300 under a local tree: %v", errno)
		}
		fi, err := os.Stat(filepath.Join(dir, "noread"))
		if err != nil || fi.Mode().Perm() != 0o300 {
			t.Fatalf("subdir mode=%v err=%v, want 0300", fi.Mode().Perm(), err)
		}
	})
}

// A descriptor-bound chmod must change the inode it pinned, not whatever the
// leaf name points at now. A chmod by name and a name swapped for a symlink
// are not atomic, so the change would leave the declared tree. The same
// descriptor path backs the filesystem's chmod operation; the creation path
// itself no longer writes a mode (see mkdirExact).
func TestMkdirModeCorrectionAfterLeafSymlinkSwap__PinsDirectoryAndLeavesTargetUntouched(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "tree")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o755); err != nil {
		t.Fatal(err)
	}

	// Reproduce the interleaving the fix closes: create the directory, pin it,
	// swap the name for a symlink pointing outside, then correct the mode.
	leaf := filepath.Join(dir, "swapped")
	if err := os.Mkdir(leaf, 0o755); err != nil {
		t.Fatal(err)
	}
	parent, err := openHostDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	created, err := openHostDirectoryAt(parent, "swapped")
	if err != nil {
		t.Fatal(err)
	}
	defer created.Close()
	if err := os.Remove(leaf); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, leaf); err != nil {
		t.Fatal(err)
	}

	// The pin itself must refuse a leaf that is now a symlink; that is what
	// keeps a substitution from being opened at all.
	if _, err := openHostDirectoryAt(parent, "swapped"); err == nil {
		t.Fatalf("pin followed a symlink leaf")
	}
	if err := chmodDescriptor(created, 0o300); err != nil {
		t.Fatalf("chmod pinned directory: %v", err)
	}
	fi, err := os.Stat(outside)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("out-of-tree directory mode = %o, want untouched 0755", fi.Mode().Perm())
	}
}

// A mkdir inside a shared tree must keep the setgid bit the kernel inherits
// from the parent. Correcting the caller's umask by writing the requested word
// over the new directory would clear it, and every directory created below
// would then belong to the creator's group instead of the shared one.
func TestMkdirUnderSetgidTree__KeepsInheritedSetgidBit(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("directory setgid inheritance is a Linux behaviour")
	}
	dir := t.TempDir()
	shared := filepath.Join(dir, "shared")
	if err := os.Mkdir(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	// os.FileMode keeps setgid in a flag, not in the permission word: the
	// literal 0o2755 would pass zero special bits here and quietly test
	// nothing. This is the same confusion that dropped the bit in production.
	if err := os.Chmod(shared, 0o755|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(shared); err != nil || fi.Mode()&os.ModeSetgid == 0 {
		t.Skipf("host could not mark %s setgid: %v", shared, err)
	}

	root, _ := sourceRoot(t, &Layout{Local: staticLocal{roots: []string{dir}}, HostDirs: map[string]bool{"/": true}})
	parent, _, errno := lookupChild(t, root, shared)
	if errno != 0 {
		t.Fatalf("lookup shared tree: %v", errno)
	}
	var out fuse.EntryOut
	if _, errno := parent.Mkdir(context.Background(), "team", 0o750, &out); errno != 0 {
		t.Fatalf("mkdir in a setgid tree: %v", errno)
	}

	team := filepath.Join(shared, "team")
	var st syscall.Stat_t
	if err := syscall.Stat(team, &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&unix.S_ISGID == 0 {
		t.Fatalf("created directory mode %#o lost the inherited setgid bit", st.Mode)
	}
	if perm := st.Mode & 0o777; perm != 0o750 {
		t.Fatalf("created directory permissions = %#o, want 0750 from the request", perm)
	}
	// The consequence the bit exists for: the next level still inherits it.
	if err := os.Mkdir(filepath.Join(team, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Stat(filepath.Join(team, "nested"), &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&unix.S_ISGID == 0 {
		t.Fatalf("next level mode %#o did not inherit the shared group", st.Mode)
	}
}

// The descriptor path and the pre-6.6 fallback must set the same mode. The
// fallback goes through os.Chmod, whose FileMode keeps special bits in flags,
// so a Unix word handed to it directly would drop setgid on exactly the
// machines that take that branch. The test calls the real fallback function on
// a host that has fchmodat2, because reproducing ENOSYS here would only test a
// re-implementation of the branch rather than the branch itself.
func TestChmodDescriptorFallback__MatchesFchmodatModeIncludingSetgid(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("fchmodat2 is a Linux syscall")
	}
	dir := t.TempDir()
	mk := func(name string) (*os.File, string) {
		path := filepath.Join(dir, name)
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
		f, err := openHostDirectory(path)
		if err != nil {
			t.Fatal(err)
		}
		return f, path
	}
	pinned, pinnedPath := mk("pinned")
	defer pinned.Close()
	fallback, fallbackPath := mk("fallback")
	defer fallback.Close()

	const mode = 0o2750
	if err := unix.Fchmodat(int(pinned.Fd()), "", mode, unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if err == unix.ENOSYS || err == unix.EOPNOTSUPP {
			t.Skip("this kernel has no fchmodat2 to compare against")
		}
		t.Fatal(err)
	}
	if _, err := os.Stat(hostDescriptorPath(fallback)); err != nil {
		t.Fatal(err)
	}
	if err := chmodDescriptorFallback(fallback, mode); err != nil {
		t.Fatal(err)
	}
	var want, got syscall.Stat_t
	if err := syscall.Stat(pinnedPath, &want); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Stat(fallbackPath, &got); err != nil {
		t.Fatal(err)
	}
	if want.Mode&0o7777 != got.Mode&0o7777 {
		t.Fatalf("fallback mode %#o != descriptor mode %#o", got.Mode&0o7777, want.Mode&0o7777)
	}
	if got.Mode&unix.S_ISGID == 0 {
		t.Fatalf("fallback dropped setgid: mode %#o", got.Mode&0o7777)
	}
}

// A worker that is neither in the parent's group nor has CAP_FSETID cannot keep
// S_ISGID through a chmod (chmod(2)), so the mode correction may not be a
// chmod. The worker's own umask may not mask the caller's mode either: the
// kernel already applied the caller's umask, and the bits a second mask removes
// cannot be restored. One real creation has to carry both the requested mode
// and the inheritance, and the next level has to keep the shared group.
//
// The capability is dropped on the worker's own thread, the one that runs
// mkdirat: capabilities are per thread, so dropping it here would leave the
// creating thread privileged and a chmod-based correction would pass this test.
// Building a setgid parent owned by another group needs root; the filesystem
// test stage runs the suite as root in a container.
func TestMkdirUnderForeignSetgidTree__KeepsCallerModeAndInheritedGroup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("directory setgid inheritance is a Linux behaviour")
	}
	base := t.TempDir()
	shared, gid := setgidParentForOtherGroup(t, base)

	// A worker umask that clears the group write bit the caller asked for.
	old := unix.Umask(0o022)
	defer unix.Umask(old)

	var creatingThreadCaps atomic.Uint32
	useExactMkdirWorker(t, newExactMkdirWorker(func() error {
		if err := dropCapFSETIDOnThread(&creatingThreadCaps); err != nil {
			return err
		}
		if got := creatingThreadCaps.Load(); got&(1<<unix.CAP_FSETID) != 0 {
			return fmt.Errorf("the creating thread still holds CAP_FSETID (effective %#x)", got)
		}
		return unix.Unshare(unix.CLONE_FS)
	}))

	root, _ := sourceRoot(t, &Layout{Local: staticLocal{roots: []string{base}}, HostDirs: map[string]bool{"/": true}})
	parent, _, errno := lookupChild(t, root, shared)
	if errno != 0 {
		t.Fatalf("lookup shared tree: %v", errno)
	}
	var out fuse.EntryOut
	if _, errno := parent.Mkdir(context.Background(), "team", 0o775, &out); errno != 0 {
		t.Fatalf("mkdir in a setgid tree this worker does not own: %v", errno)
	}
	// The caller's 0775, the parent's GID and the inherited S_ISGID: the worker
	// umask of 0022 must not appear anywhere.
	assertSharedDirectory(t, filepath.Join(shared, "team"), gid, 0o775)
	if got := out.Attr.Mode & 0o7777; got != 0o2775 {
		t.Fatalf("created entry mode = %#o, want 02775", got)
	}
	// The next level is where a lost bit shows: without it the group is no
	// longer inherited.
	if err := os.Mkdir(filepath.Join(shared, "team", "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	assertSharedDirectory(t, filepath.Join(shared, "team", "nested"), gid, 0o700)
	// A directory without a read bit still has to come out exactly as asked.
	if _, errno := parent.Mkdir(context.Background(), "noread", 0o300, &out); errno != 0 {
		t.Fatalf("mkdir 0300 in a setgid tree: %v", errno)
	}
	assertSharedDirectory(t, filepath.Join(shared, "noread"), gid, 0o300)
}

// When the worker cannot get a private fs_struct, creation must fail instead of
// falling back to the ordinary syscall: that call would apply the worker's mask
// on top of the caller's, report success, and leave a directory with a mode
// nobody asked for. The failure is not sticky either, so one failed attempt
// does not turn every later local mkdir into an error.
func TestMkdirWithoutPrivateFSStruct__FailsThenSucceedsOnRetry(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the per-thread creation mask is a Linux behaviour")
	}
	base := t.TempDir()
	dir := filepath.Join(base, "tree")
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}

	// A worker umask that would strip the caller's group write bit if the
	// request fell back to the ordinary syscall.
	old := unix.Umask(0o022)
	defer unix.Umask(old)

	attempts := 0
	useExactMkdirWorker(t, newExactMkdirWorker(func() error {
		attempts++
		if attempts == 1 {
			return unix.ENOMEM
		}
		return unix.Unshare(unix.CLONE_FS)
	}))

	root, _ := sourceRoot(t, &Layout{Local: staticLocal{roots: []string{dir}}, HostDirs: map[string]bool{"/": true}})
	parent, _, errno := lookupChild(t, root, dir)
	if errno != 0 {
		t.Fatalf("lookup local tree: %v", errno)
	}
	var out fuse.EntryOut
	if _, errno := parent.Mkdir(context.Background(), "team", 0o775, &out); errno != syscall.ENOMEM {
		t.Fatalf("mkdir without a private fs_struct = %v, want the initialisation error", errno)
	}
	if _, err := os.Stat(filepath.Join(dir, "team")); !os.IsNotExist(err) {
		t.Fatalf("failed creation left a directory behind: %v", err)
	}
	// The next request retries the worker and creates with the caller's mode.
	if _, errno := parent.Mkdir(context.Background(), "team", 0o775, &out); errno != 0 {
		t.Fatalf("mkdir after a failed initialisation: %v", errno)
	}
	fi, err := os.Stat(filepath.Join(dir, "team"))
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o775 {
		t.Fatalf("created mode = %#o, want the caller's 0775", got)
	}
}

// setgidParentForOtherGroup creates a world-writable setgid directory whose
// group this process is not a member of, which is the state the kernel's chmod
// rule is about.
func setgidParentForOtherGroup(t *testing.T, base string) (string, uint32) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("assigning a parent group this process is not in needs root; the filesystem test stage runs as root")
	}
	used := map[uint32]bool{uint32(os.Getegid()): true}
	if groups, err := os.Getgroups(); err == nil {
		for _, g := range groups {
			used[uint32(g)] = true
		}
	}
	var gid uint32
	for candidate := uint32(4242); candidate < 4252 && gid == 0; candidate++ {
		if !used[candidate] {
			gid = candidate
		}
	}
	if gid == 0 {
		t.Skip("every candidate group id is already one of this process's groups")
	}
	shared := filepath.Join(base, "shared")
	if err := os.Mkdir(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(shared, 0, int(gid)); err != nil {
		t.Skipf("cannot assign group %d: %v", gid, err)
	}
	if err := os.Chmod(shared, os.ModeSetgid|0o777); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(shared, &st); err != nil {
		t.Fatal(err)
	}
	if st.Gid != gid || st.Mode&unix.S_ISGID == 0 {
		t.Fatalf("test parent is not a foreign setgid tree: gid=%d mode=%#o", st.Gid, st.Mode)
	}
	return shared, gid
}

// The worker's own umask must not appear in a created directory: the kernel
// already applied the caller's mask, and a worker mask that clears a bit the
// caller kept cannot be undone afterwards (a chmod would drop the inherited
// S_ISGID). This runs without root and covers the mask handling itself; the
// foreign-group case above covers the inheritance in CI.
func TestMkdirUnderWorkerUmask__AppliesOnlyCallerMask(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the per-thread creation mask is a Linux behaviour")
	}
	base := t.TempDir()
	plain := filepath.Join(base, "plain")
	shared := filepath.Join(base, "shared")
	for _, dir := range []string{plain, shared} {
		if err := os.Mkdir(dir, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(shared, os.ModeSetgid|0o777); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(shared); err != nil || fi.Mode()&os.ModeSetgid == 0 {
		t.Skipf("host could not mark %s setgid: %v", shared, err)
	}

	// A worker umask that clears the group write bit the caller asked for.
	old := unix.Umask(0o022)
	defer unix.Umask(old)

	root, _ := sourceRoot(t, &Layout{Local: staticLocal{roots: []string{base}}, HostDirs: map[string]bool{"/": true}})
	var out fuse.EntryOut
	var st syscall.Stat_t

	plainNode, _, errno := lookupChild(t, root, plain)
	if errno != 0 {
		t.Fatalf("lookup plain tree: %v", errno)
	}
	if _, errno := plainNode.Mkdir(context.Background(), "team", 0o775, &out); errno != 0 {
		t.Fatalf("mkdir 0775 under a 0022 worker mask: %v", errno)
	}
	if err := syscall.Stat(filepath.Join(plain, "team"), &st); err != nil {
		t.Fatal(err)
	}
	if got := st.Mode & 0o7777; got != 0o775 {
		t.Fatalf("created mode = %#o, want 0775: the worker's umask masked the caller's mode", got)
	}

	sharedNode, _, errno := lookupChild(t, root, shared)
	if errno != 0 {
		t.Fatalf("lookup shared tree: %v", errno)
	}
	if _, errno := sharedNode.Mkdir(context.Background(), "team", 0o775, &out); errno != 0 {
		t.Fatalf("mkdir 0775 in a setgid tree: %v", errno)
	}
	if err := syscall.Stat(filepath.Join(shared, "team"), &st); err != nil {
		t.Fatal(err)
	}
	if got := st.Mode & 0o7777; got != 0o2775 {
		t.Fatalf("created mode = %#o, want 02775", got)
	}
}

func assertSharedDirectory(t *testing.T, path string, gid uint32, perm uint32) {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	if st.Gid != gid {
		t.Fatalf("%s gid = %d, want the parent's %d", path, st.Gid, gid)
	}
	if st.Mode&unix.S_ISGID == 0 {
		t.Fatalf("%s mode %#o lost the inherited setgid bit", path, st.Mode)
	}
	if got := st.Mode & 0o777; got != perm {
		t.Fatalf("%s permissions = %#o, want %#o", path, got, perm)
	}
}
