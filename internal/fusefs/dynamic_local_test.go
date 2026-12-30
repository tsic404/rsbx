package fusefs

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/hanwen/go-fuse/v2/fuse"

	"rsbx/internal/proto"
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

func captureWarnings() (func(string), func() []string) {
	var warnings []string
	return func(message string) {
			warnings = append(warnings, message)
		}, func() []string {
			return append([]string(nil), warnings...)
		}
}

func hasWarning(warnings []string, glob, matched string) bool {
	for _, warning := range warnings {
		if strings.Contains(warning, glob) && strings.Contains(warning, matched) {
			return true
		}
	}
	return false
}

// A glob match that was already a file by the time the mount state was built
// must not become a root or fail the session; the daemon answers the same name.
func TestAllocationIgnoredGlobNonDirectory__WarnsAndLeavesRemoteVisible(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "env")
	home := filepath.Join(env, "task", "codex-home")
	if err := os.MkdirAll(filepath.Dir(home), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(home, []byte("local-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	glob := filepath.Join(env, "*", "codex-home")
	warn, warnings := captureWarnings()
	root, remote := sourceRoot(t, &Layout{
		Local:        staticLocal{roots: []string{home}},
		GlobRoots:    []string{home},
		DynamicLocal: []DynamicPattern{{Glob: glob, Anchor: env}},
		HostDirs:     map[string]bool{"/": true},
		Warn:         warn,
	})
	daemonFile(t, remote, filepath.Join(home, "state.txt"), []byte("REMOTE"), 0o600)

	node, _ := lookupNode(t, root, filepath.Join(home, "state.txt"))
	if node.src.kind != sourceRemote {
		t.Fatalf("ignored glob root did not fall back to remote: kind=%v", node.src.kind)
	}
	if got := string(readNode(t, node)); got != "REMOTE" {
		t.Fatalf("ignored glob match read %q, want remote content", got)
	}
	if root.state.hasTree(home) {
		t.Fatal("a non-directory glob match became a local tree")
	}
	if got := warnings(); len(got) != 1 || !hasWarning(got, glob, home) {
		t.Fatalf("warnings = %q, want rule and ignored path", got)
	}
	if matched, err := root.state.RefreshDynamicMatched(home); err != nil || matched {
		t.Fatalf("repeated non-directory match = (%v, %v), want ignored not installed", matched, err)
	}
	if got := warnings(); len(got) != 1 {
		t.Fatalf("repeated lookup repeated the warning: %q", got)
	}
}

// Post-mount discovery classifies each candidate by its current directory
// entry: only a real directory becomes a root, while files and links warn and
// leave the daemon's same-named entry reachable.
func TestPostMountGlobNonDirectories__IgnoredWithWarningAndRemoteFallback(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "env")
	if err := os.MkdirAll(env, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "state.txt"), []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	glob := filepath.Join(env, "*", "codex-home")
	warn, warnings := captureWarnings()
	lay := dynamicLayout(env)
	lay.Warn = warn
	root, remote := sourceRoot(t, lay)

	fileTask := filepath.Join(env, "file-task")
	if err := os.MkdirAll(fileTask, 0o755); err != nil {
		t.Fatal(err)
	}
	fileHome := filepath.Join(fileTask, "codex-home")
	if err := os.WriteFile(fileHome, []byte("local-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	daemonFile(t, remote, filepath.Join(fileHome, "state.txt"), []byte("REMOTE-FILE"), 0o600)

	fileState, _ := lookupNode(t, root, filepath.Join(fileHome, "state.txt"))
	if got := string(readNode(t, fileState)); got != "REMOTE-FILE" {
		t.Fatalf("file match served %q, want remote content", got)
	}
	if root.state.hasTree(fileHome) {
		t.Fatal("post-mount file became a local tree")
	}
	if got := warnings(); !hasWarning(got, glob, fileHome) {
		t.Fatalf("file match warnings = %q", got)
	}
	if matched, err := root.state.RefreshDynamicMatched(fileHome); err != nil || matched {
		t.Fatalf("repeated file match = (%v, %v), want ignored", matched, err)
	}
	if got := warnings(); len(got) != 1 {
		t.Fatalf("repeated file lookup repeated the warning: %q", got)
	}

	linkTask := filepath.Join(env, "link-task")
	if err := os.MkdirAll(linkTask, 0o755); err != nil {
		t.Fatal(err)
	}
	linkHome := filepath.Join(linkTask, "codex-home")
	if err := os.Symlink(outside, linkHome); err != nil {
		t.Fatal(err)
	}
	daemonFile(t, remote, filepath.Join(linkHome, "state.txt"), []byte("REMOTE-LINK"), 0o600)
	linkState, _ := lookupNode(t, root, filepath.Join(linkHome, "state.txt"))
	if got := string(readNode(t, linkState)); got != "REMOTE-LINK" {
		t.Fatalf("symlink match exposed %q, want remote content", got)
	}
	if root.state.hasTree(linkHome) {
		t.Fatal("symlink to a directory became a local tree")
	}
	if got := warnings(); !hasWarning(got, glob, linkHome) {
		t.Fatalf("symlink match warnings = %q", got)
	}

	danglingTask := filepath.Join(env, "dangling-task")
	if err := os.MkdirAll(danglingTask, 0o755); err != nil {
		t.Fatal(err)
	}
	danglingHome := filepath.Join(danglingTask, "codex-home")
	if err := os.Symlink(filepath.Join(base, "missing"), danglingHome); err != nil {
		t.Fatal(err)
	}
	daemonFile(t, remote, filepath.Join(danglingHome, "state.txt"), []byte("REMOTE-DANGLING"), 0o600)
	danglingState, _ := lookupNode(t, root, filepath.Join(danglingHome, "state.txt"))
	if got := string(readNode(t, danglingState)); got != "REMOTE-DANGLING" {
		t.Fatalf("dangling symlink match served %q, want remote content", got)
	}
	if root.state.hasTree(danglingHome) {
		t.Fatal("dangling symlink became a local tree")
	}
	if got := warnings(); !hasWarning(got, glob, danglingHome) {
		t.Fatalf("dangling symlink match warnings = %q", got)
	}

	dirTask := filepath.Join(env, "dir-task")
	dirHome := filepath.Join(dirTask, "codex-home")
	if err := os.MkdirAll(dirHome, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirHome, "state.txt"), []byte("LOCAL-DIR"), 0o600); err != nil {
		t.Fatal(err)
	}
	daemonFile(t, remote, filepath.Join(dirHome, "state.txt"), []byte("REMOTE-DIR"), 0o600)
	dirState, _ := lookupNode(t, root, filepath.Join(dirHome, "state.txt"))
	if got := string(readNode(t, dirState)); got != "LOCAL-DIR" {
		t.Fatalf("ordinary directory match served %q, want local content", got)
	}
	if !root.state.hasTree(dirHome) {
		t.Fatal("post-mount ordinary directory was not installed")
	}
	if got := warnings(); len(got) != 3 || hasWarning(got, glob, dirHome) {
		t.Fatalf("warnings after directory match = %q", got)
	}
}

// A root that was included by the glob and is later replaced by a non-directory
// is missing for that local rule: lookups and descendant access answer ENOENT
// without exposing the daemon copy, and a recreated directory is served again.
func TestDynamicRootReplacedByNonDirectory__ReturnsENOENTAndRecoversAsDirectory(t *testing.T) {
	base := t.TempDir()
	env := filepath.Join(base, "env")
	home := filepath.Join(env, "task", "codex-home")
	root, remote := sourceRoot(t, dynamicLayout(env))
	task := installDynamicRoot(t, root, remote, env, home, true)
	if err := os.WriteFile(filepath.Join(home, "state.txt"), []byte("LOCAL"), 0o600); err != nil {
		t.Fatal(err)
	}
	daemonFile(t, remote, filepath.Join(home, "state.txt"), []byte("REMOTE"), 0o600)
	node, _, errno := lookupChild(t, task, "codex-home")
	if errno != 0 {
		t.Fatalf("initial lookup: %v", errno)
	}
	state, _, errno := lookupChild(t, node, "state.txt")
	if errno != 0 {
		t.Fatalf("initial state lookup: %v", errno)
	}
	if got := string(readNode(t, state)); got != "LOCAL" {
		t.Fatalf("initial content = %q, want LOCAL", got)
	}

	if err := os.RemoveAll(home); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(home, []byte("not-a-directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	remote.calls = nil
	var out fuse.EntryOut
	if _, errno := task.Lookup(context.Background(), "codex-home", &out); errno != syscall.ENOENT {
		t.Fatalf("lookup replaced root = %v, want ENOENT", errno)
	}
	var attr fuse.AttrOut
	if errno := node.Getattr(context.Background(), nil, &attr); errno != syscall.ENOENT {
		t.Fatalf("getattr replaced root = %v, want ENOENT", errno)
	}
	if _, errno := node.Lookup(context.Background(), "state.txt", &out); errno != syscall.ENOENT {
		t.Fatalf("lookup below replaced root = %v, want ENOENT", errno)
	}
	if names := listedNames(t, task); names["codex-home"] {
		t.Fatalf("parent listing exposed replaced local root: %v", names)
	}
	for _, call := range remote.calls {
		if call.Path == home || strings.HasPrefix(call.Path, home+"/") {
			t.Fatalf("replaced local root reached the daemon: %+v", call)
		}
	}

	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "state.txt"), []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(home); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, home); err != nil {
		t.Fatal(err)
	}
	remote.calls = nil
	if _, errno := task.Lookup(context.Background(), "codex-home", &out); errno != syscall.ENOENT {
		t.Fatalf("lookup symlink-replaced root = %v, want ENOENT", errno)
	}
	if errno := node.Getattr(context.Background(), nil, &attr); errno != syscall.ENOENT {
		t.Fatalf("getattr symlink-replaced root = %v, want ENOENT", errno)
	}
	if names := listedNames(t, task); names["codex-home"] {
		t.Fatalf("parent listing exposed symlink-replaced root: %v", names)
	}
	for _, call := range remote.calls {
		if call.Path == home || strings.HasPrefix(call.Path, home+"/") {
			t.Fatalf("symlink-replaced local root reached the daemon: %+v", call)
		}
	}

	if err := os.Remove(home); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "state.txt"), []byte("REBUILT"), 0o600); err != nil {
		t.Fatal(err)
	}
	rebuilt, _, errno := lookupChild(t, task, "codex-home")
	if errno != 0 {
		t.Fatalf("lookup recreated root: %v", errno)
	}
	rebuiltState, _, errno := lookupChild(t, rebuilt, "state.txt")
	if errno != 0 {
		t.Fatalf("lookup recreated content: %v", errno)
	}
	if got := string(readNode(t, rebuiltState)); got != "REBUILT" {
		t.Fatalf("recreated content = %q, want REBUILT", got)
	}
	if names := listedNames(t, task); !names["codex-home"] {
		t.Fatalf("parent listing lost recreated root: %v", names)
	}
}

// A real directory included on the first lookup is not a reserved missing
// root. Replacing it before any later refresh must stay local ENOENT instead
// of being reclassified as an ignored glob match.
func TestIncludedDynamicRootReplacedBeforeRefresh__ReturnsENOENTWithoutWarning(t *testing.T) {
	for _, kind := range []string{"file", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			env := filepath.Join(base, "env")
			home := filepath.Join(env, "task", "codex-home")
			if err := os.MkdirAll(home, 0o755); err != nil {
				t.Fatal(err)
			}
			warn, warnings := captureWarnings()
			lay := dynamicLayout(env)
			lay.Warn = warn
			root, remote := sourceRoot(t, lay)
			daemonFile(t, remote, filepath.Join(home, "state.txt"), []byte("REMOTE"), 0o600)

			parent, _ := lookupNode(t, root, filepath.Join(env, "task"))
			node, _, errno := lookupChild(t, parent, "codex-home")
			if errno != 0 {
				t.Fatalf("initial lookup: %v", errno)
			}

			if err := os.RemoveAll(home); err != nil {
				t.Fatal(err)
			}
			if kind == "file" {
				if err := os.WriteFile(home, []byte("not-a-directory"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				outside := filepath.Join(base, "outside")
				if err := os.MkdirAll(outside, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(outside, "state.txt"), []byte("SECRET"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, home); err != nil {
					t.Fatal(err)
				}
			}

			remote.calls = nil
			var out fuse.EntryOut
			if _, errno := parent.Lookup(context.Background(), "codex-home", &out); errno != syscall.ENOENT {
				t.Fatalf("lookup replaced root = %v, want ENOENT", errno)
			}
			var attr fuse.AttrOut
			if errno := node.Getattr(context.Background(), nil, &attr); errno != syscall.ENOENT {
				t.Fatalf("getattr replaced root = %v, want ENOENT", errno)
			}
			if names := listedNames(t, parent); names["codex-home"] {
				t.Fatalf("parent listing exposed replaced local root: %v", names)
			}
			for _, call := range remote.calls {
				if call.Path == home || strings.HasPrefix(call.Path, home+"/") {
					t.Fatalf("replaced local root reached the daemon: %+v", call)
				}
			}
			if got := warnings(); len(got) != 0 {
				t.Fatalf("included root replacement warned as an ignored glob match: %q", got)
			}
		})
	}
}

// A missing root becomes included when a session mkdir succeeds or a parent
// listing observes the new host directory. Replacing it before any later
// refresh must keep the included-root ENOENT behavior, not reclassify it as an
// ignored glob match.
func TestReservedRootIncludedThenReplacedBeforeRefresh__ReturnsENOENTWithoutWarning(t *testing.T) {
	for _, included := range []string{"mkdir", "enumeration"} {
		for _, kind := range []string{"file", "symlink"} {
			t.Run(included+"_"+kind, func(t *testing.T) {
				base := t.TempDir()
				env := filepath.Join(base, "env")
				home := filepath.Join(env, "task", "codex-home")
				if err := os.MkdirAll(filepath.Join(env, "task"), 0o755); err != nil {
					t.Fatal(err)
				}
				warn, warnings := captureWarnings()
				lay := dynamicLayout(env)
				lay.Warn = warn
				root, remote := sourceRoot(t, lay)
				daemonFile(t, remote, filepath.Join(home, "state.txt"), []byte("REMOTE"), 0o600)

				parent, _ := lookupNode(t, root, filepath.Join(env, "task"))
				var out fuse.EntryOut
				if _, errno := parent.Lookup(context.Background(), "codex-home", &out); errno != syscall.ENOENT {
					t.Fatalf("first lookup = %v, want ENOENT", errno)
				}
				switch included {
				case "mkdir":
					if _, errno := parent.Mkdir(context.Background(), "codex-home", 0o711, &out); errno != 0 {
						t.Fatalf("mkdir included root: %v", errno)
					}
				case "enumeration":
					if err := os.Mkdir(home, 0o711); err != nil {
						t.Fatal(err)
					}
					if names := listedNames(t, parent); !names["codex-home"] {
						t.Fatalf("parent listing did not show the local directory: %v", names)
					}
					requireListedMode(t, parent, "codex-home", proto.SIFDIR|0o711)
				}

				if err := os.RemoveAll(home); err != nil {
					t.Fatal(err)
				}
				if kind == "file" {
					if err := os.WriteFile(home, []byte("not-a-directory"), 0o600); err != nil {
						t.Fatal(err)
					}
				} else {
					outside := filepath.Join(base, "outside")
					if err := os.MkdirAll(outside, 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(outside, "state.txt"), []byte("SECRET"), 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(outside, home); err != nil {
						t.Fatal(err)
					}
				}

				remote.calls = nil
				if _, errno := parent.Lookup(context.Background(), "codex-home", &out); errno != syscall.ENOENT {
					t.Fatalf("lookup replaced root = %v, want ENOENT", errno)
				}
				if names := listedNames(t, parent); names["codex-home"] {
					t.Fatalf("parent listing exposed replaced local root: %v", names)
				}
				for _, call := range remote.calls {
					if call.Path == home || strings.HasPrefix(call.Path, home+"/") {
						t.Fatalf("replaced local root reached the daemon: %+v", call)
					}
				}
				if got := warnings(); len(got) != 0 {
					t.Fatalf("included root replacement warned as an ignored glob match: %q", got)
				}
			})
		}
	}
}

// Parent enumeration must classify a reserved child the same way a lookup
// does, even when no child lookup happened first.
func TestEnumerationFirstMissingRootLaterNonDirectory__ShowsRemoteEntryAndWarns(t *testing.T) {
	for _, kind := range []string{"file", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			env := filepath.Join(base, "env")
			home := filepath.Join(env, "task", "codex-home")
			if err := os.MkdirAll(filepath.Join(env, "task"), 0o755); err != nil {
				t.Fatal(err)
			}
			warn, warnings := captureWarnings()
			lay := dynamicLayout(env)
			lay.Warn = warn
			root, remote := sourceRoot(t, lay)
			daemonFile(t, remote, filepath.Join(home, "state.txt"), []byte("REMOTE"), 0o600)
			if err := os.Chmod(remote.host(home), 0o711); err != nil {
				t.Fatal(err)
			}

			parent, _ := lookupNode(t, root, filepath.Join(env, "task"))
			var out fuse.EntryOut
			if _, errno := parent.Lookup(context.Background(), "codex-home", &out); errno != syscall.ENOENT {
				t.Fatalf("first lookup = %v, want ENOENT", errno)
			}
			if names := listedNames(t, parent); names["codex-home"] {
				t.Fatalf("missing reserved root exposed remote entry: %v", names)
			}
			if got := warnings(); len(got) != 0 {
				t.Fatalf("missing root warned before a match existed: %q", got)
			}

			if kind == "file" {
				if err := os.WriteFile(home, []byte("host-file"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				outside := filepath.Join(base, "outside")
				if err := os.MkdirAll(outside, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(outside, "state.txt"), []byte("SECRET"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, home); err != nil {
					t.Fatal(err)
				}
			}

			names := listedNames(t, parent)
			if !names["codex-home"] {
				t.Fatalf("first enumeration hid the remote entry: %v", names)
			}
			requireListedMode(t, parent, "codex-home", proto.SIFDIR|0o711)
			glob := filepath.Join(env, "*", "codex-home")
			if got := warnings(); len(got) != 1 || !hasWarning(got, glob, home) {
				t.Fatalf("warnings = %q, want one rule and path", got)
			}
			state, _, errno := lookupChild(t, parent, "codex-home/state.txt")
			if errno != 0 {
				t.Fatalf("lookup remote state = %v", errno)
			}
			if got := string(readNode(t, state)); got != "REMOTE" {
				t.Fatalf("content = %q, want REMOTE", got)
			}
		})
	}

	t.Run("included_replaced_hidden", func(t *testing.T) {
		base := t.TempDir()
		env := filepath.Join(base, "env")
		home := filepath.Join(env, "task", "codex-home")
		if err := os.MkdirAll(home, 0o755); err != nil {
			t.Fatal(err)
		}
		warn, warnings := captureWarnings()
		lay := dynamicLayout(env)
		lay.Warn = warn
		root, remote := sourceRoot(t, lay)
		daemonFile(t, remote, filepath.Join(home, "state.txt"), []byte("REMOTE"), 0o600)
		parent, _ := lookupNode(t, root, filepath.Join(env, "task"))
		if _, _, errno := lookupChild(t, parent, "codex-home"); errno != 0 {
			t.Fatalf("initial lookup: %v", errno)
		}
		if err := os.RemoveAll(home); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(home, []byte("not-a-directory"), 0o600); err != nil {
			t.Fatal(err)
		}
		remote.calls = nil
		if names := listedNames(t, parent); names["codex-home"] {
			t.Fatalf("enumeration exposed replaced local root: %v", names)
		}
		for _, call := range remote.calls {
			if call.Path == home || strings.HasPrefix(call.Path, home+"/") {
				t.Fatalf("replaced local root reached the daemon: %+v", call)
			}
		}
		if got := warnings(); len(got) != 0 {
			t.Fatalf("included root replacement warned: %q", got)
		}
	})
}

// A stale refresh that observed the reserved state before a concurrent Mkdir
// included the root must not discard the included tree when it resumes.
func TestStaleReservedRefreshCannotDiscardIncludedRoot(t *testing.T) {
	for _, kind := range []string{"file", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			env := filepath.Join(base, "env")
			home := filepath.Join(env, "task", "codex-home")
			if err := os.MkdirAll(filepath.Join(env, "task"), 0o755); err != nil {
				t.Fatal(err)
			}
			warn, warnings := captureWarnings()
			lay := dynamicLayout(env)
			lay.Warn = warn
			root, remote := sourceRoot(t, lay)
			daemonFile(t, remote, filepath.Join(home, "state.txt"), []byte("REMOTE"), 0o600)

			parent, _ := lookupNode(t, root, filepath.Join(env, "task"))
			var out fuse.EntryOut
			if _, errno := parent.Lookup(context.Background(), "codex-home", &out); errno != syscall.ENOENT {
				t.Fatalf("first lookup = %v, want ENOENT", errno)
			}

			entered := make(chan struct{})
			release := make(chan struct{})
			first := make(chan struct{}, 1)
			first <- struct{}{}
			root.state.beforeReservedClassify = func() {
				select {
				case <-first:
					close(entered)
					<-release
				default:
				}
			}
			staleDone := make(chan syscall.Errno, 1)
			go func() {
				var staleOut fuse.EntryOut
				_, errno := parent.Lookup(context.Background(), "codex-home", &staleOut)
				staleDone <- errno
			}()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("stale refresh did not reach the reserved classification point")
			}

			var mkOut fuse.EntryOut
			if _, errno := parent.Mkdir(context.Background(), "codex-home", 0o711, &mkOut); errno != 0 {
				t.Fatalf("mkdir while stale refresh paused: %v", errno)
			}
			if err := os.RemoveAll(home); err != nil {
				t.Fatal(err)
			}
			if kind == "file" {
				if err := os.WriteFile(home, []byte("not-a-directory"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				outside := filepath.Join(base, "outside")
				if err := os.MkdirAll(outside, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(outside, "state.txt"), []byte("SECRET"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, home); err != nil {
					t.Fatal(err)
				}
			}
			remote.calls = nil
			close(release)
			select {
			case errno := <-staleDone:
				if errno != syscall.ENOENT {
					t.Fatalf("stale refresh lookup = %v, want ENOENT", errno)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("stale refresh did not finish")
			}

			if _, errno := parent.Lookup(context.Background(), "codex-home", &out); errno != syscall.ENOENT {
				t.Fatalf("lookup replaced root = %v, want ENOENT", errno)
			}
			if names := listedNames(t, parent); names["codex-home"] {
				t.Fatalf("parent listing exposed replaced local root: %v", names)
			}
			for _, call := range remote.calls {
				if call.Path == home || strings.HasPrefix(call.Path, home+"/") {
					t.Fatalf("replaced local root reached the daemon: %+v", call)
				}
			}
			if got := warnings(); len(got) != 0 {
				t.Fatalf("stale refresh warned as an ignored glob match: %q", got)
			}
		})
	}
}

// A declared snapshot asset that also matches a glob must remain visible in
// enumeration, while an ignored glob without another declaration falls back.
func TestDeclaredAssetMatchingGlob__EnumerationAndLookupStayLocal(t *testing.T) {
	for _, remoteExists := range []bool{false, true} {
		name := "without_remote"
		if remoteExists {
			name = "with_remote"
		}
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			asset := filepath.Join(base, "program")
			mustHostFile(t, asset, "LOCAL-PROGRAM", 0o755)
			glob := filepath.Join(base, "*")
			warn, warnings := captureWarnings()
			root, remote := sourceRoot(t, &Layout{
				ExecPaths:    []string{asset},
				LocalExec:    func(string) bool { return true },
				DynamicLocal: []DynamicPattern{{Glob: glob, Anchor: base}},
				HostDirs:     map[string]bool{"/": true},
				Warn:         warn,
			})
			if remoteExists {
				daemonFile(t, remote, asset, []byte("REMOTE-PROGRAM"), 0o600)
			}

			parent, _ := lookupNode(t, root, base)
			names := listedNames(t, parent)
			if !names["program"] {
				t.Fatalf("enumeration lost the declared asset: %v", names)
			}
			requireListedMode(t, parent, "program", proto.SIFREG|0o755)
			node, _ := lookupNode(t, root, asset)
			requireBacking(t, node, asset, sourceHost, true)
			if got := string(readNode(t, node)); got != "LOCAL-PROGRAM" {
				t.Fatalf("asset content = %q, want LOCAL-PROGRAM", got)
			}
			if got := warnings(); !hasWarning(got, glob, asset) {
				t.Fatalf("warnings = %q, want ignored glob rule and path", got)
			}
		})
	}

	t.Run("ignored_plain_glob_falls_back", func(t *testing.T) {
		base := t.TempDir()
		plain := filepath.Join(base, "plain")
		mustHostFile(t, plain, "LOCAL-PLAIN", 0o600)
		glob := filepath.Join(base, "*")
		warn, warnings := captureWarnings()
		root, remote := sourceRoot(t, &Layout{
			DynamicLocal: []DynamicPattern{{Glob: glob, Anchor: base}},
			HostDirs:     map[string]bool{"/": true},
			Warn:         warn,
		})
		daemonFile(t, remote, plain, []byte("REMOTE-PLAIN"), 0o644)

		parent, _ := lookupNode(t, root, base)
		names := listedNames(t, parent)
		if !names["plain"] {
			t.Fatalf("ignored glob hid the remote entry: %v", names)
		}
		requireListedMode(t, parent, "plain", proto.SIFREG|0o644)
		node, _ := lookupNode(t, root, plain)
		requireBacking(t, node, plain, sourceRemote, false)
		if got := string(readNode(t, node)); got != "REMOTE-PLAIN" {
			t.Fatalf("fallback content = %q, want REMOTE-PLAIN", got)
		}
		if got := warnings(); !hasWarning(got, glob, plain) {
			t.Fatalf("warnings = %q, want ignored glob rule and path", got)
		}
	})
}

// Two refreshes that both saw no tree race on first installation. If one
// publishes the real directory and it is later replaced, the other's late
// non-directory result must not mark the published tree ignored.
func TestStaleInstallCannotMarkIncludedTreeIgnored(t *testing.T) {
	for _, kind := range []string{"file", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			env := filepath.Join(base, "env")
			home := filepath.Join(env, "task", "codex-home")
			if err := os.MkdirAll(home, 0o755); err != nil {
				t.Fatal(err)
			}
			warn, warnings := captureWarnings()
			lay := dynamicLayout(env)
			lay.Warn = warn
			root, remote := sourceRoot(t, lay)
			daemonFile(t, remote, filepath.Join(home, "state.txt"), []byte("REMOTE"), 0o600)
			parent, _ := lookupNode(t, root, filepath.Join(env, "task"))

			entered := make(chan struct{})
			release := make(chan struct{})
			var paused atomic.Bool
			root.state.beforeInstallTree = func() {
				if paused.CompareAndSwap(false, true) {
					close(entered)
					<-release
				}
			}
			staleDone := make(chan syscall.Errno, 1)
			go func() {
				var staleOut fuse.EntryOut
				_, errno := parent.Lookup(context.Background(), "codex-home", &staleOut)
				staleDone <- errno
			}()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("stale refresh did not reach the tree installation point")
			}

			if _, _, errno := lookupChild(t, parent, "codex-home"); errno != 0 {
				t.Fatalf("concurrent include: %v", errno)
			}
			if err := os.RemoveAll(home); err != nil {
				t.Fatal(err)
			}
			if kind == "file" {
				if err := os.WriteFile(home, []byte("not-a-directory"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				outside := filepath.Join(base, "outside")
				if err := os.MkdirAll(outside, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(outside, "state.txt"), []byte("SECRET"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, home); err != nil {
					t.Fatal(err)
				}
			}
			remote.calls = nil
			close(release)
			select {
			case errno := <-staleDone:
				if errno != syscall.ENOENT {
					t.Fatalf("stale install lookup = %v, want ENOENT", errno)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("stale install did not finish")
			}

			var out fuse.EntryOut
			if _, errno := parent.Lookup(context.Background(), "codex-home", &out); errno != syscall.ENOENT {
				t.Fatalf("lookup replaced root = %v, want ENOENT", errno)
			}
			if names := listedNames(t, parent); names["codex-home"] {
				t.Fatalf("parent listing exposed replaced local root: %v", names)
			}
			for _, call := range remote.calls {
				if call.Path == home || strings.HasPrefix(call.Path, home+"/") {
					t.Fatalf("replaced local root reached the daemon: %+v", call)
				}
			}
			if got := warnings(); len(got) != 0 {
				t.Fatalf("stale install warned as an ignored glob match: %q", got)
			}
		})
	}
}

// A root reserved while missing was never included, so a file or link that
// appears later is ignored with a warning and the remaining rules answer it.
func TestMissingDynamicRootLaterNonDirectory__WarnsAndUsesRemainingRules(t *testing.T) {
	for _, kind := range []string{"file", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			env := filepath.Join(base, "env")
			home := filepath.Join(env, "task", "codex-home")
			if err := os.MkdirAll(filepath.Join(env, "task"), 0o755); err != nil {
				t.Fatal(err)
			}
			warn, warnings := captureWarnings()
			lay := dynamicLayout(env)
			lay.Warn = warn
			root, remote := sourceRoot(t, lay)
			daemonFile(t, remote, filepath.Join(home, "state.txt"), []byte("REMOTE"), 0o600)

			parent, _ := lookupNode(t, root, filepath.Join(env, "task"))
			var out fuse.EntryOut
			if _, errno := parent.Lookup(context.Background(), "codex-home", &out); errno != syscall.ENOENT {
				t.Fatalf("first lookup = %v, want ENOENT", errno)
			}
			if got := warnings(); len(got) != 0 {
				t.Fatalf("missing root warned before a match existed: %q", got)
			}

			if kind == "file" {
				if err := os.WriteFile(home, []byte("host-file"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				outside := filepath.Join(base, "outside")
				if err := os.MkdirAll(outside, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(outside, "state.txt"), []byte("SECRET"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, home); err != nil {
					t.Fatal(err)
				}
			}

			if _, errno := parent.Lookup(context.Background(), "codex-home", &out); errno != 0 {
				t.Fatalf("lookup after non-directory appeared = %v, want remote directory", errno)
			}
			state, _, errno := lookupChild(t, parent, "codex-home/state.txt")
			if errno != 0 {
				t.Fatalf("lookup remote state = %v", errno)
			}
			if got := string(readNode(t, state)); got != "REMOTE" {
				t.Fatalf("content = %q, want REMOTE", got)
			}
			if root.state.hasTree(home) {
				t.Fatal("a later non-directory stayed installed as a local tree")
			}
			glob := filepath.Join(env, "*", "codex-home")
			if got := warnings(); !hasWarning(got, glob, home) {
				t.Fatalf("warnings = %q, want rule and path", got)
			}
			if _, _, errno := lookupChild(t, parent, "codex-home/state.txt"); errno != 0 {
				t.Fatalf("repeated remote lookup = %v", errno)
			}
			if got := warnings(); len(got) != 1 {
				t.Fatalf("repeated lookup repeated the warning: %q", got)
			}
		})
	}
}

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

func TestDynamicMatchSymlinkedOutsideAnchor__IgnoresWithoutFollowing(t *testing.T) {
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
	var warnings []string
	lay.Warn = func(message string) { warnings = append(warnings, message) }
	st := newMountState(lay)
	if err := st.RefreshDynamic(filepath.Join(env, "task", "codex-home", "state.txt")); err != nil {
		t.Fatalf("ignored symlink refresh: %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], filepath.Join(env, "*", "codex-home")) ||
		!strings.Contains(warnings[0], filepath.Join(env, "task", "codex-home")) {
		t.Fatalf("symlink warning = %q", warnings)
	}
	if st.hasTree(filepath.Join(env, "task", "codex-home")) {
		t.Fatal("a symlink match became a local tree")
	}
	if kind := st.route(filepath.Join(env, "task", "codex-home", "state.txt")).kind; kind != sourceRemote {
		t.Fatalf("route kind = %v, want remote for an ignored symlink", kind)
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
