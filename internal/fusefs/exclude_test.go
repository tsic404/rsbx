package fusefs

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"

	"rsbx/internal/paths"
	"rsbx/internal/proto"
)

// excludeLayout builds the view layout the sandbox worker hands to the fuse
// filesystem: merged writable and read-only local rules, their glob patterns as
// dynamic rules, and the validated local.exclude_paths as exclusion patterns.
func excludeLayout(t *testing.T, writable, readOnly, excludes []string) *Layout {
	t.Helper()
	w, err := paths.New(writable, false)
	if err != nil {
		t.Fatalf("writable paths: %v", err)
	}
	r, err := paths.New(readOnly, true)
	if err != nil {
		t.Fatalf("read-only paths: %v", err)
	}
	patterns := append(append([]paths.Pattern{}, w.Patterns()...), r.Patterns()...)
	local := w.With(r).WithPatterns(patterns).WithResolvedAnchors()
	ex, err := paths.NewExclusions(excludes)
	if err != nil {
		t.Fatalf("local.exclude_paths: %v", err)
	}
	hostDirs := map[string]bool{}
	for _, root := range local.Roots() {
		for q := root; ; q = filepath.Dir(q) {
			hostDirs[q] = true
			if q == "/" {
				break
			}
		}
	}
	lay := &Layout{
		Local:     local,
		GlobRoots: local.GlobRoots(),
		HostDirs:  hostDirs,
	}
	for _, p := range local.Patterns() {
		lay.DynamicLocal = append(lay.DynamicLocal, DynamicPattern{
			Glob: p.Glob, Anchor: p.Anchor, AnchorResolved: p.AnchorResolved, ReadOnly: p.ReadOnly,
		})
	}
	for _, p := range ex.Patterns() {
		lay.ExcludePatterns = append(lay.ExcludePatterns, ExcludePattern{
			Path: p.Path, Glob: p.Glob, Anchor: p.Anchor, AnchorResolved: p.AnchorResolved,
		})
	}
	return lay
}

func mustHostDir(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustHostFile(t *testing.T, p, data string, mode os.FileMode) {
	t.Helper()
	mustHostDir(t, filepath.Dir(p))
	if err := os.WriteFile(p, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
}

func remoteDir(t *testing.T, remote *mappedRemote, p string) {
	t.Helper()
	if err := os.MkdirAll(remote.host(p), 0o755); err != nil {
		t.Fatal(err)
	}
}

func replaceRemoteFile(t *testing.T, remote *mappedRemote, p string, data []byte, mode os.FileMode) {
	t.Helper()
	target := remote.host(p)
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	tmp := target + ".replace"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, target); err != nil {
		t.Fatal(err)
	}
}

func requireBacking(t *testing.T, node *Node, p string, kind sourceKind, readOnly bool) {
	t.Helper()
	if node.src.kind != kind || node.src.readOnly != readOnly {
		t.Fatalf("%s: backing kind=%v readOnly=%v, want kind=%v readOnly=%v",
			p, node.src.kind, node.src.readOnly, kind, readOnly)
	}
}

func requireListed(t *testing.T, node *Node, want ...string) {
	t.Helper()
	got := listedNames(t, node)
	if len(got) != len(want) {
		t.Fatalf("listed %v, want exactly %v", got, want)
	}
	for _, name := range want {
		if !got[name] {
			t.Fatalf("listed %v, missing %q", got, name)
		}
	}
}

func requireListedMode(t *testing.T, node *Node, name string, want uint32) {
	t.Helper()
	mode, ok := listedMode(t, node, name)
	if !ok {
		t.Fatalf("listing of %s is missing %q", node.currentPath(), name)
	}
	if mode != want {
		t.Fatalf("listing of %s: %s mode=%o, want %o", node.currentPath(), name, mode, want)
	}
}

// TestExclusionRules__LongestPrefixDepthAndReadOnlyOwnership covers the TC-4c-rules
// rule set: the longest matching prefix by normalized segment depth decides the
// owning side, deeper positive rules re-include, deeper negative rules re-exclude,
// and every path that stays local keeps the read-only declaration it was covered
// by (C-8), even after a deeper positive rule re-included it.
func TestExclusionRules__LongestPrefixDepthAndReadOnlyOwnership(t *testing.T) {
	base := t.TempDir()
	tasks := filepath.Join(base, "tasks")
	home := filepath.Join(tasks, "r", "home")

	mustHostDir(t, filepath.Join(home, "skills", "private", "shared"))
	mustHostDir(t, filepath.Join(home, "tie"))
	mustHostDir(t, filepath.Join(base, "outside"))
	mustHostFile(t, filepath.Join(home, "config"), "host-config", 0o600)
	mustHostFile(t, filepath.Join(home, "skills-extra"), "host-extra", 0o600)
	mustHostFile(t, filepath.Join(home, "skills", "private", "state"), "host-state", 0o600)

	lay := excludeLayout(t,
		[]string{filepath.Join(tasks, "*", "home"), filepath.Join(home, "skills", "private"), filepath.Join(home, "tie")},
		[]string{home},
		[]string{
			filepath.Join(tasks, "*", "home", "skills"),
			filepath.Join(home, "skills", "private", "shared"),
			filepath.Join(tasks, "*", "home", "tie"),
			filepath.Join(base, "outside"),
		},
	)
	root, remote := sourceRoot(t, lay)
	daemonFile(t, remote, filepath.Join(home, "skills", "marker"), []byte("remote-skills"), 0o644)
	daemonFile(t, remote, filepath.Join(home, "skills", "private", "shared", "item"), []byte("remote-item"), 0o644)
	daemonFile(t, remote, filepath.Join(home, "tie", "file"), []byte("remote-tie"), 0o644)
	daemonFile(t, remote, filepath.Join(base, "outside", "marker"), []byte("remote-outside"), 0o644)

	for _, tc := range []struct{ path, want string }{
		{filepath.Join(home, "config"), "host-config"},
		{filepath.Join(home, "skills-extra"), "host-extra"},
		{filepath.Join(home, "skills", "private", "state"), "host-state"},
	} {
		node, _ := lookupNode(t, root, tc.path)
		requireBacking(t, node, tc.path, sourceHost, true)
		if got := string(readNode(t, node)); got != tc.want {
			t.Fatalf("%s read %q, want %q", tc.path, got, tc.want)
		}
	}
	for _, tc := range []struct{ path, want string }{
		{filepath.Join(home, "skills", "marker"), "remote-skills"},
		{filepath.Join(home, "skills", "private", "shared", "item"), "remote-item"},
		{filepath.Join(home, "tie", "file"), "remote-tie"},
		{filepath.Join(base, "outside", "marker"), "remote-outside"},
	} {
		node, _ := lookupNode(t, root, tc.path)
		requireBacking(t, node, tc.path, sourceRemote, false)
		if got := string(readNode(t, node)); got != tc.want {
			t.Fatalf("%s read %q, want %q", tc.path, got, tc.want)
		}
	}

	// Enumeration is one decision per child: each side's own names appear once
	// with the owning side's attributes.
	homeNode, _ := lookupNode(t, root, home)
	requireListed(t, homeNode, "config", "skills", "skills-extra", "tie")
	// Entries the host directory read brings back carry the entry type only;
	// attrs are statted on lookup, not in the listing.
	requireListedMode(t, homeNode, "config", proto.SIFREG)
	requireListedMode(t, homeNode, "skills-extra", proto.SIFREG)
	requireListedMode(t, homeNode, "skills", proto.SIFDIR|0o755)
	requireListedMode(t, homeNode, "tie", proto.SIFDIR|0o755)

	skillsNode, _ := lookupNode(t, root, filepath.Join(home, "skills"))
	requireListed(t, skillsNode, "private", "marker")
	requireListedMode(t, skillsNode, "private", proto.SIFDIR|0o755)
	requireListedMode(t, skillsNode, "marker", proto.SIFREG|0o644)

	privateNode, _ := lookupNode(t, root, filepath.Join(home, "skills", "private"))
	requireListed(t, privateNode, "state", "shared")
	requireListedMode(t, privateNode, "state", proto.SIFREG)
	requireListedMode(t, privateNode, "shared", proto.SIFDIR|0o755)
}

// A deeper glob that matches a non-directory is ignored for precedence too, so
// a remote exception above it still owns lookup, attributes and enumeration.
func TestIgnoredDeeperGlobNonDirectory__DoesNotOverrideRemoteException(t *testing.T) {
	base := t.TempDir()
	tasks := filepath.Join(base, "tasks")
	home := filepath.Join(tasks, "r", "home")
	private := filepath.Join(home, "skills", "private")
	glob := filepath.Join(tasks, "*", "home", "skills", "private")

	mustHostDir(t, filepath.Join(home, "skills"))
	mustHostFile(t, private, "host-private", 0o600)
	warn, warnings := captureWarnings()
	lay := excludeLayout(t,
		[]string{filepath.Join(tasks, "*", "home"), glob},
		nil,
		[]string{filepath.Join(home, "skills")},
	)
	lay.Warn = warn
	root, remote := sourceRoot(t, lay)
	daemonFile(t, remote, private, []byte("remote-private"), 0o640)

	node, _ := lookupNode(t, root, private)
	requireBacking(t, node, private, sourceRemote, false)
	if got := string(readNode(t, node)); got != "remote-private" {
		t.Fatalf("content = %q, want remote-private", got)
	}
	var attr fuse.AttrOut
	if errno := node.Getattr(context.Background(), nil, &attr); errno != 0 {
		t.Fatalf("getattr: %v", errno)
	}
	if attr.Mode != proto.SIFREG|0o640 {
		t.Fatalf("attr mode = %o, want remote %o", attr.Mode, proto.SIFREG|0o640)
	}
	skills, _ := lookupNode(t, root, filepath.Join(home, "skills"))
	requireListed(t, skills, "private")
	requireListedMode(t, skills, "private", proto.SIFREG|0o640)
	if got := warnings(); !hasWarning(got, glob, private) {
		t.Fatalf("warnings = %q, want rule and path", got)
	}

	if err := os.Remove(private); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(private, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(private, "local.txt"), []byte("LOCAL-DIR"), 0o600); err != nil {
		t.Fatal(err)
	}
	localPath := filepath.Join(private, "local.txt")
	localNode, _ := lookupNode(t, root, localPath)
	requireBacking(t, localNode, localPath, sourceHost, false)
	if got := string(readNode(t, localNode)); got != "LOCAL-DIR" {
		t.Fatalf("re-included content = %q, want LOCAL-DIR", got)
	}
	skills, _ = lookupNode(t, root, filepath.Join(home, "skills"))
	requireListedMode(t, skills, "private", proto.SIFDIR|0o755)
}

// TestExclusionRules__WritesSidesAndReadOnlyFailures covers the write side of the
// rule set: a remote-owned name is answered by the daemon only, a local read-only
// claim fails the write explicitly, and a failed write is never redirected to the
// other side.
func TestExclusionRules__WritesSidesAndReadOnlyFailures(t *testing.T) {
	base := t.TempDir()
	tasks := filepath.Join(base, "tasks")
	home := filepath.Join(tasks, "r", "home")

	mustHostDir(t, filepath.Join(home, "skills", "private"))
	mustHostFile(t, filepath.Join(home, "config"), "host-config", 0o600)
	mustHostFile(t, filepath.Join(home, "skills", "marker"), "host-marker", 0o600)

	lay := excludeLayout(t,
		[]string{filepath.Join(tasks, "*", "home"), filepath.Join(home, "skills", "private")},
		[]string{home},
		[]string{filepath.Join(tasks, "*", "home", "skills")},
	)
	root, remote := sourceRoot(t, lay)
	markerPath := filepath.Join(home, "skills", "marker")
	daemonFile(t, remote, markerPath, []byte("remote-v1"), 0o644)

	marker, _ := lookupNode(t, root, markerPath)
	requireBacking(t, marker, markerPath, sourceRemote, false)
	h, _, errno := marker.Open(context.Background(), uint32(os.O_WRONLY|os.O_TRUNC))
	if errno != 0 {
		t.Fatalf("open remote marker for write: %v", errno)
	}
	if _, errno := marker.Write(context.Background(), h, []byte("remote-v2"), 0); errno != 0 {
		t.Fatalf("write remote marker: %v", errno)
	}
	h.(*handle).Release(context.Background())
	if got, err := os.ReadFile(remote.host(markerPath)); err != nil || string(got) != "remote-v2" {
		t.Fatalf("remote marker = %q (%v), want remote-v2", got, err)
	}
	if got, err := os.ReadFile(markerPath); err != nil || string(got) != "host-marker" {
		t.Fatalf("host same-name file = %q (%v), want untouched host-marker", got, err)
	}

	// A write to a local read-only claim fails explicitly and neither side
	// changes.
	config, _ := lookupNode(t, root, filepath.Join(home, "config"))
	requireBacking(t, config, filepath.Join(home, "config"), sourceHost, true)
	if _, _, errno := config.Open(context.Background(), uint32(os.O_WRONLY|os.O_TRUNC)); errno != syscall.EROFS {
		t.Fatalf("open local read-only file for write errno=%v, want EROFS", errno)
	}
	homeNode, _ := lookupNode(t, root, home)
	var out fuse.EntryOut
	if _, _, _, errno := homeNode.Create(context.Background(), "new", uint32(os.O_CREATE|os.O_WRONLY), 0o644, &out); errno != syscall.EROFS {
		t.Fatalf("create inside local read-only dir errno=%v, want EROFS", errno)
	}
	if got, err := os.ReadFile(filepath.Join(home, "config")); err != nil || string(got) != "host-config" {
		t.Fatalf("host config = %q (%v), want untouched host-config", got, err)
	}
	if _, err := os.Stat(filepath.Join(home, "new")); !os.IsNotExist(err) {
		t.Fatal("a write inside a local read-only tree reached the host anyway")
	}
	if _, err := os.Stat(remote.host(filepath.Join(home, "new"))); !os.IsNotExist(err) {
		t.Fatal("a write inside a local read-only tree reached the daemon")
	}

	// A new name inside a remote-owned directory is created by the daemon.
	skillsNode, _ := lookupNode(t, root, filepath.Join(home, "skills"))
	remoteOut := fuse.EntryOut{}
	newNode, newHandle, _, errno := skillsNode.Create(context.Background(), "remote-new", uint32(os.O_CREATE|os.O_WRONLY), 0o644, &remoteOut)
	if errno != 0 {
		t.Fatalf("create inside remote dir: %v", errno)
	}
	if _, errno := newNode.Operations().(*Node).Write(context.Background(), newHandle, []byte("created"), 0); errno != 0 {
		t.Fatalf("write into remote creation: %v", errno)
	}
	newHandle.(*handle).Release(context.Background())
	if got, err := os.ReadFile(remote.host(filepath.Join(home, "skills", "remote-new"))); err != nil || string(got) != "created" {
		t.Fatalf("remote new file = %q (%v), want created", got, err)
	}
}

// TestExclusionRules__RenameAndStructuralAncestorErrors covers the structural
// errors without the read-only declaration: a cross-source rename reports EXDEV
// first, and a structural ancestor containing an ownership boundary cannot be
// removed or renamed.
func TestExclusionRules__RenameAndStructuralAncestorErrors(t *testing.T) {
	t.Run("cross_source_rename_is_EXDEV", func(t *testing.T) {
		base := t.TempDir()
		tasks := filepath.Join(base, "tasks")
		home := filepath.Join(tasks, "r", "home")

		mustHostDir(t, filepath.Join(home, "skills", "private"))
		mustHostFile(t, filepath.Join(home, "config"), "host-config", 0o600)
		mustHostFile(t, filepath.Join(home, "skills", "private", "state"), "host-state", 0o600)

		lay := excludeLayout(t,
			[]string{filepath.Join(tasks, "*", "home"), filepath.Join(home, "skills", "private"), filepath.Join(home, "tie")},
			nil,
			[]string{filepath.Join(tasks, "*", "home", "skills"), filepath.Join(home, "skills", "private", "shared")},
		)
		root, remote := sourceRoot(t, lay)
		sharedItem := filepath.Join(home, "skills", "private", "shared", "item")
		daemonFile(t, remote, sharedItem, []byte("remote-item"), 0o644)

		homeNode, _ := lookupNode(t, root, home)
		skillsNode, _ := lookupNode(t, root, filepath.Join(home, "skills"))
		if errno := homeNode.Rename(context.Background(), "config", skillsNode.EmbeddedInode(), "config-moved", 0); errno != syscall.EXDEV {
			t.Fatalf("cross-source rename errno=%v, want EXDEV", errno)
		}
		if got, err := os.ReadFile(filepath.Join(home, "config")); err != nil || string(got) != "host-config" {
			t.Fatalf("host config = %q (%v), want unchanged", got, err)
		}
		if _, err := os.Stat(remote.host(filepath.Join(home, "skills", "config-moved"))); !os.IsNotExist(err) {
			t.Fatal("cross-source rename reached the daemon side")
		}

		// The structural ancestor holding the boundary cannot be removed.
		if errno := skillsNode.Rmdir(context.Background(), "private"); errno != syscall.EROFS {
			t.Fatalf("remove structural ancestor errno=%v, want EROFS", errno)
		}
		if got, err := os.ReadFile(filepath.Join(home, "skills", "private", "state")); err != nil || string(got) != "host-state" {
			t.Fatalf("host state = %q (%v), want unchanged", got, err)
		}
		if got, err := os.ReadFile(remote.host(sharedItem)); err != nil || string(got) != "remote-item" {
			t.Fatalf("remote item = %q (%v), want unchanged", got, err)
		}
	})

	t.Run("same_source_ancestor_rename_is_EROFS", func(t *testing.T) {
		base := t.TempDir()
		home := filepath.Join(base, "home")

		mustHostDir(t, filepath.Join(home, "skills"))
		mustHostDir(t, filepath.Join(home, "skills", "private"))
		mustHostFile(t, filepath.Join(home, "skills", "private", "state"), "host-state", 0o600)

		lay := excludeLayout(t,
			[]string{home},
			nil,
			[]string{filepath.Join(home, "skills", "private", "shared")},
		)
		root, remote := sourceRoot(t, lay)
		daemonFile(t, remote, filepath.Join(home, "skills", "private", "shared", "item"), []byte("remote-item"), 0o644)

		homeNode, _ := lookupNode(t, root, home)
		if errno := homeNode.Rename(context.Background(), "skills", homeNode.EmbeddedInode(), "skills-renamed", 0); errno != syscall.EROFS {
			t.Fatalf("rename structural ancestor errno=%v, want EROFS", errno)
		}
		if _, err := os.Stat(filepath.Join(home, "skills")); err != nil {
			t.Fatalf("host skills: %v, want unchanged", err)
		}
		if _, err := os.Stat(filepath.Join(home, "skills-renamed")); !os.IsNotExist(err) {
			t.Fatal("the structural ancestor was renamed")
		}
		if got, err := os.ReadFile(remote.host(filepath.Join(home, "skills", "private", "shared", "item"))); err != nil || string(got) != "remote-item" {
			t.Fatalf("remote item = %q (%v), want unchanged", got, err)
		}
	})
}

// TestExclusionRules__OmittedExceptionsKeepLocalRules covers the degenerate
// declaration: without an exception, the same rules resolve entirely local, and
// an empty or omitted exception list behaves like none at all.
func TestExclusionRules__OmittedExceptionsKeepLocalRules(t *testing.T) {
	for _, tc := range []struct {
		name     string
		excludes []string
	}{
		{name: "omitted", excludes: nil},
		{name: "empty", excludes: []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			tasks := filepath.Join(base, "tasks")
			home := filepath.Join(tasks, "r", "home")
			mustHostDir(t, filepath.Join(home, "skills"))
			mustHostDir(t, filepath.Join(home, "tie"))
			mustHostFile(t, filepath.Join(home, "skills", "marker"), "host-marker", 0o600)
			mustHostFile(t, filepath.Join(home, "tie", "file"), "host-tie", 0o600)

			lay := excludeLayout(t, []string{filepath.Join(tasks, "*", "home")}, []string{home}, tc.excludes)
			root, remote := sourceRoot(t, lay)
			daemonFile(t, remote, filepath.Join(home, "skills", "marker"), []byte("remote-marker"), 0o644)
			daemonFile(t, remote, filepath.Join(home, "tie", "file"), []byte("remote-tie"), 0o644)

			for _, tc := range []struct{ path, want string }{
				{filepath.Join(home, "skills", "marker"), "host-marker"},
				{filepath.Join(home, "tie", "file"), "host-tie"},
			} {
				node, _ := lookupNode(t, root, tc.path)
				requireBacking(t, node, tc.path, sourceHost, true)
				if got := string(readNode(t, node)); got != tc.want {
					t.Fatalf("%s read %q, want %q", tc.path, got, tc.want)
				}
			}
		})
	}
}

// TestExclusionRules__RootExceptionBeatsLocalRootRule covers the depth-zero
// tie: a root local rule and a root exception match at the same depth, the
// exception wins, and the host root is not opened for the excluded paths.
// Without the exception the same local root rule still serves the host tree,
// so the match itself, not the depth value, decides the tie.
func TestExclusionRules__RootExceptionBeatsLocalRootRule(t *testing.T) {
	base := t.TempDir()
	mustHostFile(t, filepath.Join(base, "host-only"), "host", 0o600)

	rootLayout := func(t *testing.T, excludes []string) *Layout {
		t.Helper()
		ex, err := paths.NewExclusions(excludes)
		if err != nil {
			t.Fatalf("local.exclude_paths: %v", err)
		}
		lay := &Layout{Local: staticLocal{roots: []string{"/"}}}
		for _, p := range ex.Patterns() {
			lay.ExcludePatterns = append(lay.ExcludePatterns, ExcludePattern{
				Path: p.Path, Glob: p.Glob, Anchor: p.Anchor, AnchorResolved: p.AnchorResolved,
			})
		}
		return lay
	}

	lay := rootLayout(t, []string{"/"})
	root, remote := sourceRoot(t, lay)
	daemonFile(t, remote, filepath.Join(base, "remote-only"), []byte("remote"), 0o644)
	remotePath := filepath.Join(t.TempDir(), "remote.txt")
	daemonFile(t, remote, remotePath, []byte("remote"), 0o644)

	hostOnly := filepath.Join(base, "host-only")
	if got := root.state.route(hostOnly).kind; got != sourceRemote {
		t.Fatalf("%s routed to %v, want remote", hostOnly, got)
	}
	for _, p := range []string{filepath.Join(base, "remote-only"), remotePath} {
		node, _ := lookupNode(t, root, p)
		requireBacking(t, node, p, sourceRemote, false)
		if got := string(readNode(t, node)); got != "remote" {
			t.Fatalf("%s read %q, want %q", p, got, "remote")
		}
	}

	root, _ = sourceRoot(t, rootLayout(t, nil))
	node, _ := lookupNode(t, root, hostOnly)
	requireBacking(t, node, hostOnly, sourceHost, false)
	if got := string(readNode(t, node)); got != "host" {
		t.Fatalf("%s read %q, want %q", hostOnly, got, "host")
	}
}

// TestExclusionRefresh__FirstQueryAndSameNameEntries covers the refresh case
// start: both parent directories already exist on their own side, and the first
// query and enumeration already read the remote exception and the local claim
// with their own attributes, each name appearing once even when both sides
// later hold a same-name entry.
func TestExclusionRefresh__FirstQueryAndSameNameEntries(t *testing.T) {
	base := t.TempDir()
	tasks := filepath.Join(base, "tasks")
	pre := filepath.Join(tasks, "pre", "home")

	mustHostFile(t, filepath.Join(pre, "config"), "local-config", 0o600)

	lay := excludeLayout(t,
		[]string{filepath.Join(tasks, "*", "home")},
		nil,
		[]string{filepath.Join(tasks, "*", "home", "skills")},
	)
	root, remote := sourceRoot(t, lay)
	daemonFile(t, remote, filepath.Join(pre, "skills", "marker"), []byte("remote-skills"), 0o644)
	if err := os.Chmod(remote.host(filepath.Join(pre, "skills")), 0o750); err != nil {
		t.Fatal(err)
	}

	skillsNode, skillsOut := lookupNode(t, root, filepath.Join(pre, "skills"))
	requireBacking(t, skillsNode, filepath.Join(pre, "skills"), sourceRemote, false)
	if mode := skillsOut.Attr.Mode; mode&0o777 != 0o750 || mode&proto.SIFDIR == 0 {
		t.Fatalf("remote skills dir mode = %o, want SIFDIR|0750", mode)
	}
	configNode, configOut := lookupNode(t, root, filepath.Join(pre, "config"))
	requireBacking(t, configNode, filepath.Join(pre, "config"), sourceHost, false)
	if got := string(readNode(t, configNode)); got != "local-config" {
		t.Fatalf("local config read %q, want local-config", got)
	}
	if mode := configOut.Attr.Mode; mode&0o777 != 0o600 || mode&proto.SIFREG == 0 {
		t.Fatalf("local config mode = %o, want SIFREG|0600", mode)
	}

	homeNode, _ := lookupNode(t, root, pre)
	requireListed(t, homeNode, "config", "skills")
	requireListedMode(t, homeNode, "config", proto.SIFREG)
	requireListedMode(t, homeNode, "skills", proto.SIFDIR|0o750)

	// Both sides now hold the same-name entries: one name each, own attributes,
	// and the remote claim is read from the daemon even though a host file with
	// the same name exists.
	daemonFile(t, remote, filepath.Join(pre, "config"), []byte("daemon-config"), 0o644)
	mustHostDir(t, filepath.Join(pre, "skills"))
	mustHostFile(t, filepath.Join(pre, "skills", "local-item"), "local-item", 0o600)

	requireListed(t, homeNode, "config", "skills")
	requireListedMode(t, homeNode, "config", proto.SIFREG)
	requireListedMode(t, homeNode, "skills", proto.SIFDIR|0o750)

	marker, _ := lookupNode(t, root, filepath.Join(pre, "skills", "marker"))
	requireBacking(t, marker, filepath.Join(pre, "skills", "marker"), sourceRemote, false)
	if got := string(readNode(t, marker)); got != "remote-skills" {
		t.Fatalf("remote marker read %q, want remote-skills", got)
	}
	// A host entry inside the excluded directory is not served as a local name.
	child, _, errno := lookupChild(t, skillsNode, "local-item")
	if errno != syscall.ENOENT {
		t.Fatalf("lookup of local same-name child errno=%v, want ENOENT (no local fallback)", errno)
	}
	if child != nil {
		t.Fatal("a missing remote exception entry was answered from the local side")
	}
}

// TestExclusionRefresh__LateRootsAndMissingRoot covers the refresh case after
// the mount: a matching root created by the caller and a matching root the view
// creates on first named access both honor the exception before the tree is
// installed, and a deleted local root is not answered from the remote side.
func TestExclusionRefresh__LateRootsAndMissingRoot(t *testing.T) {
	base := t.TempDir()
	tasks := filepath.Join(base, "tasks")

	lay := excludeLayout(t,
		[]string{filepath.Join(tasks, "*", "home")},
		nil,
		[]string{filepath.Join(tasks, "*", "home", "skills")},
	)
	root, remote := sourceRoot(t, lay)
	daemonFile(t, remote, filepath.Join(tasks, "caller", "home", "skills", "marker"), []byte("caller-marker"), 0o644)
	daemonFile(t, remote, filepath.Join(tasks, "view", "home", "skills", "marker"), []byte("view-marker"), 0o644)

	// The caller creates a matching root after the mount; the first access reads
	// the remote exception and the sibling local claim works both ways.
	callerHome := filepath.Join(tasks, "caller", "home")
	mustHostDir(t, callerHome)
	callerSkills, _ := lookupNode(t, root, filepath.Join(callerHome, "skills"))
	requireBacking(t, callerSkills, filepath.Join(callerHome, "skills"), sourceRemote, false)
	callerMarker, _ := lookupNode(t, root, filepath.Join(callerHome, "skills", "marker"))
	requireBacking(t, callerMarker, filepath.Join(callerHome, "skills", "marker"), sourceRemote, false)
	if got := string(readNode(t, callerMarker)); got != "caller-marker" {
		t.Fatalf("caller late root skills marker read %q, want caller-marker", got)
	}
	callerHomeNode, _ := lookupNode(t, root, callerHome)
	var out fuse.EntryOut
	cfgIn, cfgHandle, _, errno := callerHomeNode.Create(context.Background(), "config", uint32(os.O_CREATE|os.O_WRONLY), 0o600, &out)
	if errno != 0 {
		t.Fatalf("create local sibling: %v", errno)
	}
	if _, errno := cfgIn.Operations().(*Node).Write(context.Background(), cfgHandle, []byte("view-config"), 0); errno != 0 {
		t.Fatalf("write local sibling: %v", errno)
	}
	cfgHandle.(*handle).Release(context.Background())
	if got := string(readNode(t, cfgIn.Operations().(*Node))); got != "view-config" {
		t.Fatalf("local sibling read %q, want view-config", got)
	}
	requireListed(t, callerHomeNode, "config", "skills")

	// The view creates the matching root before any host directory exists:
	// mkdir through the view installs the local tree and creates the root on
	// this machine, and the exception is honored for the remote skills marker.
	viewParent, _ := lookupNode(t, root, filepath.Join(tasks, "view"))
	var viewOut fuse.EntryOut
	if _, errno := viewParent.Mkdir(context.Background(), "home", 0o755, &viewOut); errno != 0 {
		t.Fatalf("mkdir view-created home: %v", errno)
	}
	viewHome, _ := lookupNode(t, root, filepath.Join(tasks, "view", "home"))
	requireBacking(t, viewHome, filepath.Join(tasks, "view", "home"), sourceHost, false)
	viewSkills, _ := lookupNode(t, root, filepath.Join(tasks, "view", "home", "skills"))
	requireBacking(t, viewSkills, filepath.Join(tasks, "view", "home", "skills"), sourceRemote, false)
	viewMarker, _ := lookupNode(t, root, filepath.Join(tasks, "view", "home", "skills", "marker"))
	requireBacking(t, viewMarker, filepath.Join(tasks, "view", "home", "skills", "marker"), sourceRemote, false)
	if got := string(readNode(t, viewMarker)); got != "view-marker" {
		t.Fatalf("view-created late root skills marker read %q, want view-marker", got)
	}
	var viewCfgOut fuse.EntryOut
	viewCfgIn, viewCfgHandle, _, errno := viewHome.Create(context.Background(), "config", uint32(os.O_CREATE|os.O_WRONLY), 0o600, &viewCfgOut)
	if errno != 0 {
		t.Fatalf("create view local sibling: %v", errno)
	}
	if _, errno := viewCfgIn.Operations().(*Node).Write(context.Background(), viewCfgHandle, []byte("view-config"), 0); errno != 0 {
		t.Fatalf("write view local sibling: %v", errno)
	}
	viewCfgHandle.(*handle).Release(context.Background())
	if got := string(readNode(t, viewCfgIn.Operations().(*Node))); got != "view-config" {
		t.Fatalf("view local sibling read %q, want view-config", got)
	}
	requireListed(t, viewHome, "config", "skills")

	// The caller deletes and recreates the local root outside the view: the
	// missing root does not fall back to the remote same-name, and the recreated
	// root restores the mixed view without a remount.
	if err := os.RemoveAll(callerHome); err != nil {
		t.Fatal(err)
	}
	child, _, errno := lookupChild(t, root, filepath.Join(tasks, "caller", "home"))
	if errno != syscall.ENOENT {
		t.Fatalf("missing local root errno=%v, want ENOENT (no remote fallback)", errno)
	}
	if child != nil {
		t.Fatal("a missing local root was answered from the remote side")
	}
	mustHostDir(t, callerHome)
	restored, _ := lookupNode(t, root, filepath.Join(callerHome, "skills"))
	requireBacking(t, restored, filepath.Join(callerHome, "skills"), sourceRemote, false)
	restoredMarker, _ := lookupNode(t, root, filepath.Join(callerHome, "skills", "marker"))
	requireBacking(t, restoredMarker, filepath.Join(callerHome, "skills", "marker"), sourceRemote, false)
	if got := string(readNode(t, restoredMarker)); got != "caller-marker" {
		t.Fatalf("recreated root skills marker read %q, want caller-marker", got)
	}
}

// TestExclusionRefresh__LocalSameNameHandleRetentionAndRemoteChildAttrs covers
// the refresh case details: a local same-name entry with no remote counterpart is
// ENOENT and not served locally, an open handle keeps the bytes it read while a
// later lookup after the retention window reads the replaced remote content, and
// a remote-listed child claimed by a local tree is answered with the host
// attributes.
func TestExclusionRefresh__LocalSameNameHandleRetentionAndRemoteChildAttrs(t *testing.T) {
	base := t.TempDir()
	tasks := filepath.Join(base, "tasks")

	lay := excludeLayout(t,
		[]string{filepath.Join(tasks, "*", "home"), filepath.Join(tasks, "z", "home", "skills", "private")},
		nil,
		[]string{filepath.Join(tasks, "*", "home", "skills")},
	)
	root, remote := sourceRoot(t, lay)

	// A local same-name entry with no remote counterpart yet is ENOENT: the
	// exception claims the name, and a missing remote exception never falls back
	// to the local file.
	xHome := filepath.Join(tasks, "x", "home")
	mustHostDir(t, filepath.Join(xHome, "skills"))
	mustHostFile(t, filepath.Join(xHome, "skills", "item"), "local-item", 0o600)
	// The daemon-side parents exist so the path is traversable; the child entry
	// itself is still missing remotely.
	remoteDir(t, remote, filepath.Join(xHome, "skills"))
	xSkills, _ := lookupNode(t, root, filepath.Join(xHome, "skills"))
	if child, _, errno := lookupChild(t, xSkills, "item"); errno != syscall.ENOENT || child != nil {
		t.Fatalf("local same-name item errno=%v child=%v, want ENOENT with no child", errno, child)
	}
	daemonFile(t, remote, filepath.Join(xHome, "skills", "item"), []byte("remote-item"), 0o644)
	item, _ := lookupNode(t, root, filepath.Join(xHome, "skills", "item"))
	requireBacking(t, item, filepath.Join(xHome, "skills", "item"), sourceRemote, false)
	if got := string(readNode(t, item)); got != "remote-item" {
		t.Fatalf("item after remote creation read %q, want remote-item", got)
	}

	// An open handle keeps the bytes it read; a fresh lookup after the retention
	// window reads the replaced content.
	yHome := filepath.Join(tasks, "y", "home")
	mustHostDir(t, yHome)
	markerPath := filepath.Join(yHome, "skills", "marker")
	daemonFile(t, remote, markerPath, []byte("v1"), 0o644)
	marker, _ := lookupNode(t, root, markerPath)
	held, _, errno := marker.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatalf("open remote marker: %v", errno)
	}
	if got := string(readHandle(t, marker, held)); got != "v1" {
		t.Fatalf("held handle read %q, want v1", got)
	}
	// Replace the remote file by rename, as another client does: the held
	// descriptor keeps the old inode's bytes.
	replaceRemoteFile(t, remote, markerPath, []byte("v2"), 0o644)
	if got := string(readHandle(t, marker, held)); got != "v1" {
		t.Fatalf("handle after remote replace read %q, want v1", got)
	}
	held.(*handle).Release(context.Background())
	time.Sleep(entryWindow + 150*time.Millisecond)
	fresh, _ := lookupNode(t, root, markerPath)
	if got := string(readNode(t, fresh)); got != "v2" {
		t.Fatalf("lookup after the window read %q, want v2", got)
	}

	// A remote-listed child that a local tree claims is answered with the host
	// attributes, not the attributes the daemon offered in its listing.
	mustHostDir(t, filepath.Join(tasks, "z", "home"))
	localDir := filepath.Join(tasks, "z", "home", "skills", "private")
	mustHostDir(t, localDir)
	if err := os.Chmod(localDir, 0o700); err != nil {
		t.Fatal(err)
	}
	remoteDir(t, remote, localDir)
	if err := os.Chmod(remote.host(localDir), 0o755); err != nil {
		t.Fatal(err)
	}
	daemonFile(t, remote, filepath.Join(tasks, "z", "home", "skills", "remote.txt"), []byte("remote-file"), 0o644)
	zSkills, _ := lookupNode(t, root, filepath.Join(tasks, "z", "home", "skills"))
	requireListed(t, zSkills, "private", "remote.txt")
	requireListedMode(t, zSkills, "private", proto.SIFDIR|0o700)
	localNode, localOut := lookupNode(t, root, localDir)
	requireBacking(t, localNode, localDir, sourceHost, false)
	if mode := localOut.Attr.Mode; mode&0o777 != 0o700 {
		t.Fatalf("claimed local child mode = %o, want 0700 from the host", mode)
	}
}

// excludeCacheMount mounts a prepared layout over a real FUSE mount with a
// counting daemon, the way a session mounts it: the daemon answers the remote
// side from the same host tree.
func excludeCacheMount(t *testing.T, lay *Layout) (mnt string, remote *cacheRemote, stop func()) {
	t.Helper()
	if testing.Short() {
		t.Skip("integration: a real FUSE mount is not a unit test")
	}
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skip("no /dev/fuse")
	}
	remote = newCacheRemote()
	lay.Remote = remote
	rootNode := NewRoot(lay)
	if err := rootNode.Err(); err != nil {
		rootNode.Close()
		remote.server.Close()
		t.Fatal(err)
	}
	base := t.TempDir()
	mnt = filepath.Join(base, "mnt")
	if err := os.MkdirAll(mnt, 0o755); err != nil {
		rootNode.Close()
		remote.server.Close()
		t.Fatal(err)
	}
	attr, negative := attrWindow, time.Duration(0)
	srv, err := fs.Mount(mnt, rootNode, &fs.Options{
		NullPermissions: true,
		MountOptions: fuse.MountOptions{
			FsName: "rsbx-exclude-test", DisableSplice: true, EnableLocks: true,
		},
		EntryTimeout:    nil,
		AttrTimeout:     &attr,
		NegativeTimeout: &negative,
	})
	if err != nil {
		rootNode.Close()
		remote.server.Close()
		t.Skipf("cannot mount FUSE here: %v", err)
	}
	var once sync.Once
	stop = func() { once.Do(func() { srv.Unmount(); rootNode.Close(); remote.server.Close() }) }
	t.Cleanup(stop)
	return mnt, remote, stop
}

// TestExclusionRefresh__DisconnectFailsWithoutCache covers the C-11 rule for a
// warm remote exception: inside the retention window the second query is answered
// without a request, after a disconnect the query fails explicitly instead of
// answering from the retained result or local content, and a new session after
// reconnecting reads the remote marker again.
func TestExclusionRefresh__DisconnectFailsWithoutCache(t *testing.T) {
	base := t.TempDir()
	tasks := filepath.Join(base, "tasks")
	home := filepath.Join(tasks, "r", "home")
	mustHostDir(t, tasks)
	mustHostFile(t, filepath.Join(home, "config"), "local-config", 0o600)
	markerPath := filepath.Join(home, "skills", "marker")
	mustHostFile(t, markerPath, "remote-marker", 0o644)

	lay := excludeLayout(t,
		[]string{filepath.Join(tasks, "*", "home")},
		nil,
		[]string{filepath.Join(tasks, "*", "home", "skills")},
	)
	mnt, remote, stop := excludeCacheMount(t, lay)
	view := inView(mnt, markerPath)

	if got, err := os.ReadFile(view); err != nil || string(got) != "remote-marker" {
		t.Fatalf("warm remote exception read %q (%v), want remote-marker", got, err)
	}
	remote.reset()
	if _, err := os.Stat(view); err != nil {
		t.Fatalf("repeat query inside the window: %v", err)
	}
	if n := remote.countPath(markerPath, proto.FxStat); n != 0 {
		t.Fatalf("repeat query inside the window sent %d stat requests, want 0", n)
	}

	remote.lose()
	if _, err := os.ReadFile(view); err == nil {
		t.Fatal("a query after the daemon disconnected was answered from the retained result")
	} else if os.IsNotExist(err) {
		t.Fatalf("a disconnected remote exception reported ENOENT instead of an explicit failure: %v", err)
	}
	stop()

	// A new session after reconnecting reads the remote marker again, and the
	// local sibling is answered without asking the daemon.
	lay2 := excludeLayout(t,
		[]string{filepath.Join(tasks, "*", "home")},
		nil,
		[]string{filepath.Join(tasks, "*", "home", "skills")},
	)
	mnt2, remote2, _ := excludeCacheMount(t, lay2)
	view2 := inView(mnt2, markerPath)
	if got, err := os.ReadFile(view2); err != nil || string(got) != "remote-marker" {
		t.Fatalf("reconnected session read %q (%v), want remote-marker", got, err)
	}
	localView := inView(mnt2, filepath.Join(home, "config"))
	if got, err := os.ReadFile(localView); err != nil || string(got) != "local-config" {
		t.Fatalf("reconnected session local sibling read %q (%v), want local-config", got, err)
	}
	_ = remote2
}
