package fusefs

import (
	"context"
	"errors"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hanwen/go-fuse/v2/fuse"
	"rsbx/internal/proto"
)

func covState(t *testing.T, lay *Layout) *mountState {
	t.Helper()
	st := newMountState(lay)
	t.Cleanup(func() { st.close() })
	return st
}

// A configuration that names something this machine cannot honour is reported
// at construction rather than at the first request.
func TestNewMountStateInvalidConfiguration__SetsError(t *testing.T) {
	cases := []struct {
		name string
		lay  *Layout
	}{
		{"relative local tree", &Layout{Local: staticLocal{roots: []string{"relative"}}}},
		{"relative executable", &Layout{ExecPaths: []string{"relative"}}},
		{"disallowed executable", &Layout{ExecPaths: []string{filepath.Join(t.TempDir(), "exec")}, LocalExec: func(string) bool { return false }}},
		{"missing runtime asset", &Layout{RuntimePaths: []string{filepath.Join(t.TempDir(), "absent")}}},
	}
	for _, c := range cases {
		st := covState(t, c.lay)
		if st.err == nil {
			t.Fatalf("%s: construction reported no error", c.name)
		}
	}
	// A relative glob root is ignored rather than failing the mount.
	st := covState(t, &Layout{GlobRoots: []string{"relative"}})
	if st.err != nil {
		t.Fatalf("relative glob root failed construction: %v", st.err)
	}
	if len(st.globRoots) != 0 {
		t.Fatalf("a relative glob root was compiled: %v", st.globRoots)
	}
}

// Duplicate assets are compiled once, and an alias symlink is accepted only
// when its target is itself a compiled asset.
func TestNewMountStateAssets__DeduplicateAndResolveAliases(t *testing.T) {
	dir := t.TempDir()
	real := covWriteHost(t, dir, "real", []byte("library"), 0o444)
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(real, alias); err != nil {
		t.Fatal(err)
	}
	st := covState(t, &Layout{
		RuntimePaths: []string{real, real},
		ExecPaths:    []string{alias},
		LocalExec:    func(string) bool { return true },
	})
	if st.err != nil {
		t.Fatalf("compiling an alias with its target reported: %v", st.err)
	}
	if len(st.assets) != 2 {
		t.Fatalf("compiled %d assets, want 2", len(st.assets))
	}
	if got := st.assets[alias].host.link; got != real {
		t.Fatalf("alias link = %q, want %q", got, real)
	}
	if st.assets[real].err != nil {
		t.Fatalf("duplicate asset error = %v", st.assets[real].err)
	}

	// An alias whose target was not compiled widens visibility, so it is a
	// construction error.
	lone := covState(t, &Layout{ExecPaths: []string{alias}, LocalExec: func(string) bool { return true }})
	if lone.err == nil {
		t.Fatal("an uncompiled alias target was accepted")
	}
}

// A dynamic tree refuses a prefix or anchor it cannot safely pin.
func TestOpenDynamicTree__RejectsBadAnchorsAndEscapingPrefix(t *testing.T) {
	base := t.TempDir()
	if tree := openDynamicTree("relative", base, "", false); tree.err == nil {
		t.Fatal("a relative prefix was accepted")
	}
	if tree := openDynamicTree(filepath.Join(base, "x"), "relative", "", false); tree.err == nil {
		t.Fatal("a relative anchor was accepted")
	}
	if tree := openDynamicTree(filepath.Join(base, "x"), base, "relative", false); tree.err == nil {
		t.Fatal("a relative resolved anchor was accepted")
	}
	tree := openDynamicTree(filepath.Join(filepath.Dir(base), "outside-cov"), base, "", false)
	if !errors.Is(tree.err, syscall.EPERM) {
		t.Fatalf("a prefix outside its anchor = %v, want EPERM", tree.err)
	}

	// A missing anchor component keeps the nearest existing parent pinned and
	// the rest as a component-by-component walk.
	anchor := filepath.Join(base, "missing")
	tree = openDynamicTree(filepath.Join(anchor, "home"), anchor, "", false)
	if tree.err != nil {
		t.Fatalf("missing anchor: %v", tree.err)
	}
	if tree.fd == nil || tree.relative == "" {
		t.Fatalf("missing anchor tree fd=%v relative=%q", tree.fd != nil, tree.relative)
	}
	if !strings.HasSuffix(tree.relative, "missing/home") {
		t.Fatalf("missing anchor relative = %q", tree.relative)
	}
	tree.fd.Close()

	// A prefix equal to its anchor pins the anchor itself.
	equal := openDynamicTree(base, base, "", false)
	if equal.err != nil || equal.fd == nil || equal.relative != "" {
		t.Fatalf("anchor-equal tree = %+v", equal)
	}
	equal.fd.Close()
}

// pinResolvedAnchor returns the longest existing prefix and the remaining
// components, and refuses a relative boundary.
func TestPinResolvedAnchor__ReturnsExistingPrefixAndTail(t *testing.T) {
	if _, _, err := pinResolvedAnchor("relative"); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("relative anchor = %v, want EPERM", err)
	}
	base := t.TempDir()
	real, tail, err := pinResolvedAnchor(filepath.Join(base, "missing", "deep"))
	if err != nil {
		t.Fatal(err)
	}
	if real != base || tail != "missing/deep" {
		t.Fatalf("resolved anchor = %q/%q, want %q/missing/deep", real, tail, base)
	}
}

// openLocalTree pins the nearest existing ancestor of a missing root, keeps a
// configured file's parent, and reports a component that is not a directory.
func TestOpenLocalTree__PinsNearestExistingAncestor(t *testing.T) {
	base := t.TempDir()
	missing := openLocalTree(filepath.Join(base, "missing", "deep"), false)
	if missing.err != nil || missing.fd == nil {
		t.Fatalf("missing root tree = %+v", missing)
	}
	if missing.relative != "missing/deep" {
		t.Fatalf("missing root relative = %q", missing.relative)
	}
	missing.fd.Close()

	file := covWriteHost(t, base, "file", []byte("x"), 0o600)
	asFile := openLocalTree(file, false)
	if asFile.err != nil || asFile.fd == nil {
		t.Fatalf("file root tree = %+v", asFile)
	}
	if asFile.relative != "file" {
		t.Fatalf("file root relative = %q, want file", asFile.relative)
	}
	asFile.fd.Close()

	underFile := openLocalTree(filepath.Join(file, "child"), false)
	if underFile.err == nil {
		t.Fatal("a root below a regular file was accepted")
	}

	root := openLocalTree(base, false)
	if root.err != nil || root.fd == nil || root.relative != "" {
		t.Fatalf("existing root tree = %+v", root)
	}
	root.fd.Close()
}

// openLocalTreeRelative refuses absolute or escaping relative paths, ignores
// a non-directory component or leaf, and stops the walk at the first missing
// component.
func TestOpenLocalTreeRelative__ValidatesRelativeAndLeaf(t *testing.T) {
	base := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(base, "fileholder"), 0o755); err != nil {
		t.Fatal(err)
	}
	covWriteHost(t, base, "fileholder/leaf", []byte("x"), 0o600)
	covWriteHost(t, base, "plainfile", []byte("x"), 0o600)
	if err := os.Symlink("dir", filepath.Join(base, "linkleaf")); err != nil {
		t.Fatal(err)
	}

	if tree := openLocalTreeRelative(base, "", "/p", false); tree.err != nil || tree.fd == nil {
		t.Fatalf("empty relative: %+v", tree)
	} else {
		tree.fd.Close()
	}
	if tree := openLocalTreeRelative(base, ".", "/p", false); tree.err != nil || tree.fd == nil {
		t.Fatalf("dot relative: %+v", tree)
	} else {
		tree.fd.Close()
	}
	for _, relative := range []string{"/abs", "..", "../x"} {
		if tree := openLocalTreeRelative(base, relative, "/p", false); !errors.Is(tree.err, syscall.EPERM) {
			t.Fatalf("relative %q = %v, want EPERM", relative, tree.err)
		}
	}
	if tree := openLocalTreeRelative(base, "missing/deep", "/p", false); tree.err != nil || tree.relative != "missing/deep" {
		t.Fatalf("missing component: %+v", tree)
	} else {
		tree.fd.Close()
	}
	if tree := openLocalTreeRelative(base, "plainfile/child", "/p", false); !tree.ignored || tree.err != nil || tree.fd != nil {
		t.Fatalf("a component that is a file: %+v", tree)
	}
	if tree := openLocalTreeRelative(base, "linkleaf", "/p", false); !tree.ignored || tree.err != nil || tree.fd != nil {
		t.Fatalf("symlink leaf: %+v", tree)
	}
	if tree := openLocalTreeRelative(base, "plainfile", "/p", false); !tree.ignored || tree.err != nil || tree.fd != nil {
		t.Fatalf("file leaf: %+v", tree)
	}
	if tree := openLocalTreeRelative(base, "absentleaf", "/p", false); tree.err != nil || tree.relative != "absentleaf" {
		t.Fatalf("missing leaf: %+v", tree)
	} else {
		tree.fd.Close()
	}
	if tree := openLocalTreeRelative(filepath.Join(base, "absent"), "", "/p", false); tree.err == nil {
		t.Fatal("a missing pin root was accepted")
	}
}

// A local tree's parent walk duplicates its pinned root, refuses escapes, and
// reports a missing component.
func TestLocalTreeParent__DuplicatesRootAndWalksComponents(t *testing.T) {
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	tree := openLocalTree(base, false)
	if tree.err != nil {
		t.Fatal(tree.err)
	}
	defer tree.fd.Close()

	for _, relative := range []string{"", "."} {
		parent, name, err := tree.parent(relative)
		if err != nil || name != "." {
			t.Fatalf("parent(%q) = %q, %v", relative, name, err)
		}
		if parent.Fd() == tree.fd.Fd() {
			t.Fatalf("parent(%q) reused the pinned descriptor instead of a duplicate", relative)
		}
		parent.Close()
	}
	parent, name, err := tree.parent("sub/leaf")
	if err != nil || name != "leaf" {
		t.Fatalf("parent(sub/leaf) = %q, %v", name, err)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(int(parent.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		t.Fatalf("parent descriptor mode = %#o", st.Mode)
	}
	parent.Close()

	for _, relative := range []string{"/abs", "..", "../x", "sub/../../x"} {
		if _, _, err := tree.parent(relative); !errors.Is(err, syscall.EPERM) {
			t.Fatalf("parent(%q) = %v, want EPERM", relative, err)
		}
	}
	if _, _, err := tree.parent("missing/leaf"); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("parent through a missing component = %v, want ENOENT", err)
	}

	broken := &localTree{prefix: "/p", err: syscall.ENOENT}
	if _, _, err := broken.parent("x"); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("parent on a broken tree = %v", err)
	}
	closed := openLocalTree(base, false)
	closed.fd.Close()
	if _, _, err := closed.parent("x"); err == nil {
		t.Fatal("parent on a closed tree reported success")
	}
}

// ensureParent creates only the ancestors of a mutation, never the leaf.
func TestLocalTreeEnsureParent__CreatesMissingComponents(t *testing.T) {
	base := t.TempDir()
	covWriteHost(t, base, "file", []byte("x"), 0o600)
	tree := openLocalTree(base, false)
	if tree.err != nil {
		t.Fatal(tree.err)
	}
	defer tree.fd.Close()

	for _, relative := range []string{"", "."} {
		if err := tree.ensureParent(relative); err != nil {
			t.Fatalf("ensureParent(%q) = %v", relative, err)
		}
	}
	for _, relative := range []string{"/abs", "..", "../x", "a/../b"} {
		if err := tree.ensureParent(relative); !errors.Is(err, syscall.EPERM) {
			t.Fatalf("ensureParent(%q) = %v, want EPERM", relative, err)
		}
	}
	if err := tree.ensureParent("a/b/leaf"); err != nil {
		t.Fatalf("ensureParent creating a/b: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(base, "a", "b")); err != nil || !fi.IsDir() {
		t.Fatalf("ensureParent did not create a/b: %v", err)
	}
	if err := tree.ensureParent("file/leaf"); err == nil {
		t.Fatal("ensureParent walked through a regular file")
	}

	broken := &localTree{prefix: "/p", err: syscall.ENOENT}
	if err := broken.ensureParent("x/y"); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("ensureParent on a broken tree = %v", err)
	}
	closed := openLocalTree(base, false)
	closed.fd.Close()
	if err := closed.ensureParent("x/y"); err == nil {
		t.Fatal("ensureParent on a closed tree reported success")
	}
}

// create applies the caller's flags and mode, truncates only when asked, and
// refuses a protected inode and a read-only tree.
func TestLocalTreeCreate__AppliesFlagsModeAndProtection(t *testing.T) {
	base := t.TempDir()
	tree := openLocalTree(base, false)
	if tree.err != nil {
		t.Fatal(tree.err)
	}
	defer tree.fd.Close()

	if _, _, err := (&localTree{prefix: base, readOnly: true}).create("x", uint32(os.O_WRONLY|os.O_CREATE), 0o600, nil); !errors.Is(err, syscall.EROFS) {
		t.Fatalf("create on a read-only tree = %v, want EROFS", err)
	}

	f, attr, err := tree.create("new", uint32(os.O_RDWR|os.O_CREATE), 0o640, map[[2]uint64]bool{})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if attr.Mode&0o7777 != 0o640 {
		t.Fatalf("created mode = %#o", attr.Mode&0o7777)
	}
	if _, err := f.WriteString("bytes"); err != nil {
		t.Fatal(err)
	}
	f.Close()

	existing, _, err := tree.create("new", uint32(os.O_WRONLY), 0, map[[2]uint64]bool{})
	if err != nil {
		t.Fatalf("open existing: %v", err)
	}
	existing.Close()
	if got, err := os.ReadFile(filepath.Join(base, "new")); err != nil || string(got) != "bytes" {
		t.Fatalf("create without O_TRUNC changed bytes: %q, %v", got, err)
	}

	var st syscall.Stat_t
	if err := syscall.Lstat(filepath.Join(base, "new"), &st); err != nil {
		t.Fatal(err)
	}
	protected := map[[2]uint64]bool{{uint64(st.Dev), uint64(st.Ino)}: true}
	if _, _, err := tree.create("new", uint32(os.O_WRONLY), 0, protected); !errors.Is(err, syscall.EROFS) {
		t.Fatalf("write create over a protected inode = %v, want EROFS", err)
	}
	read, _, err := tree.create("new", uint32(os.O_RDONLY), 0, protected)
	if err != nil {
		t.Fatalf("read create over a protected inode: %v", err)
	}
	read.Close()

	truncated, _, err := tree.create("new", uint32(os.O_WRONLY|os.O_TRUNC), 0, map[[2]uint64]bool{})
	if err != nil {
		t.Fatalf("truncating create: %v", err)
	}
	truncated.Close()
	if _, size, _ := covHostMode(t, filepath.Join(base, "new")); size != 0 {
		t.Fatalf("O_TRUNC left %d bytes", size)
	}

	if _, _, err := tree.create("a/b/c", uint32(os.O_WRONLY|os.O_CREATE), 0o600, map[[2]uint64]bool{}); err != nil {
		t.Fatalf("create under a missing ancestor: %v", err)
	} else {
		os.Remove(filepath.Join(base, "a", "b", "c"))
	}
	if _, _, err := tree.create("", uint32(os.O_WRONLY|os.O_CREATE), 0o600, map[[2]uint64]bool{}); err == nil {
		t.Fatal("create of an empty relative name reported success")
	}
	covWriteHost(t, base, "blocking", []byte("x"), 0o600)
	if _, _, err := tree.create("blocking/child", uint32(os.O_WRONLY|os.O_CREATE), 0o600, map[[2]uint64]bool{}); err == nil {
		t.Fatal("create below a regular file reported success")
	}
}

// A local tree's lookup pins an existing child and reports a missing one.
func TestLocalTreeLookup__PinsExistingChild(t *testing.T) {
	base := t.TempDir()
	file := covWriteHost(t, base, "child", []byte("bytes"), 0o600)
	tree := openLocalTree(base, false)
	if tree.err != nil {
		t.Fatal(tree.err)
	}
	defer tree.fd.Close()
	host, err := tree.lookup(filepath.Join(base, "child"))
	if err != nil {
		t.Fatal(err)
	}
	if host.attr.Ino == 0 || host.attr.Mode&proto.SIFREG == 0 {
		t.Fatalf("lookup attr = %+v", host.attr)
	}
	host.close()
	if _, err := tree.lookup(filepath.Join(base, "absent")); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("lookup of a missing name = %v, want ENOENT", err)
	}
	if _, err := (&localTree{prefix: base, err: syscall.EIO}).lookup(file); !errors.Is(err, syscall.EIO) {
		t.Fatalf("lookup on a broken tree = %v", err)
	}
}

// resolveHost reports an asset error, a broken tree, and an escaping relative
// path instead of resolving anything else.
func TestResolveHost__ReportsAssetTreeAndPathErrors(t *testing.T) {
	base := t.TempDir()
	file := covWriteHost(t, base, "child", []byte("bytes"), 0o600)
	tree := openLocalTree(base, false)
	if tree.err != nil {
		t.Fatal(tree.err)
	}
	defer tree.fd.Close()
	st := covState(t, &Layout{})

	assetErr := errors.New("asset refused")
	if _, _, err := st.resolveHost("/x", route{asset: &asset{err: assetErr}}); !errors.Is(err, assetErr) {
		t.Fatalf("resolveHost with a refused asset = %v", err)
	}
	host, err := openHostAsset(file)
	if err != nil {
		t.Fatal(err)
	}
	st.track(host)
	if got, owned, err := st.resolveHost("/x", route{asset: &asset{host: host}}); err != nil || owned || got != host {
		t.Fatalf("resolveHost with an asset = %v/%v/%v", got, owned, err)
	}
	broken := &localTree{prefix: base, err: syscall.ENOENT}
	if _, _, err := st.resolveHost("/x", route{tree: broken}); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("resolveHost with a broken tree = %v", err)
	}
	if _, _, err := st.resolveHost("/x", route{tree: tree, relative: "../escape"}); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("resolveHost with an escaping path = %v", err)
	}
}

// A closed mount state refuses to track another descriptor and closes it at
// once.
func TestTrackAfterClose__ClosesAndRefusesObject(t *testing.T) {
	base := t.TempDir()
	file := covWriteHost(t, base, "child", []byte("bytes"), 0o600)
	host, err := openHostAsset(file)
	if err != nil {
		t.Fatal(err)
	}
	st := covState(t, &Layout{})
	st.closed = true
	if st.track(host) {
		t.Fatal("a closed state accepted a descriptor")
	}
	if host.file != nil {
		t.Fatal("a refused descriptor was left open")
	}
}

// forgetResolve and forgetListing drop exactly the results a mutation made
// stale.
func TestForgetResolveAndListing__DropTheStoredResults(t *testing.T) {
	st := covState(t, &Layout{})
	sent := st.beginRequest()
	src := backing{kind: sourceRemote, attr: proto.Attr{Mode: proto.SIFREG, Ino: 5, Dev: 1}}
	st.retainResolve("/a", src, false, false, sent)
	if _, ok := st.retainedResolve("/a"); !ok {
		t.Fatal("retainResolve did not store the answer")
	}
	st.forgetResolve("/a")
	if _, ok := st.retainedResolve("/a"); ok {
		t.Fatal("forgetResolve left the answer in place")
	}

	id := dirID{dev: 1, ino: 5}
	ents := []proto.DirEntry{{Name: "x", Mode: proto.SIFREG, Attr: proto.Attr{Mode: proto.SIFREG, Ino: 9}}}
	st.retainListing(id, "/d", ents, false, sent)
	if _, ok := st.retainedListing(id); !ok {
		t.Fatal("retainListing did not store the enumeration")
	}
	st.forgetListing("/d")
	if _, ok := st.retainedListing(id); ok {
		t.Fatal("forgetListing left the enumeration in place")
	}
	// A listing read from an unconfirmed name has no path to forget.
	st.forgetListing("")
}

// A reply from an older connection generation, a reply that says this session
// created the name, or one produced during a command is never retained.
func TestRetainResolve__DropsStaleCreatedVolatileAndOlderReplies(t *testing.T) {
	st := covState(t, &Layout{})
	src := backing{kind: sourceRemote, attr: proto.Attr{Mode: proto.SIFREG, Ino: 5, Dev: 1}}
	attr := func(ino uint64) backing {
		return backing{kind: sourceRemote, attr: proto.Attr{Mode: proto.SIFREG, Ino: ino, Dev: 1}}
	}

	st.epoch = 7
	st.retainResolve("/stale", src, false, false, freshness{epoch: 6, seq: st.beginRequest().seq})
	if _, ok := st.retainedResolve("/stale"); ok {
		t.Fatal("a reply from a previous generation was retained")
	}

	fresh := st.beginRequest()
	st.retainResolve("/made", src, false, false, fresh)
	st.retainResolve("/made", src, true, false, st.beginRequest())
	if _, ok := st.retainedResolve("/made"); ok {
		t.Fatal("a name this session established was retained")
	}
	st.retainResolve("/volatile", src, false, false, st.beginRequest())
	st.retainResolve("/volatile", src, false, true, st.beginRequest())
	if _, ok := st.retainedResolve("/volatile"); ok {
		t.Fatal("a reply produced during a command was retained")
	}

	first := st.beginRequest()
	st.retainResolve("/ordered", attr(11), false, false, first)
	st.retainResolve("/ordered", attr(22), false, false, freshness{epoch: st.epoch, seq: first.seq - 1})
	if got, ok := st.retainedResolve("/ordered"); !ok || got.attr.Ino != 11 {
		t.Fatalf("an older reply replaced the newer answer: ino=%d ok=%v", got.attr.Ino, ok)
	}

	// Only daemon answers are retained at all.
	st.retainResolve("/local", backing{kind: sourceHost}, false, false, st.beginRequest())
	if _, ok := st.retainedResolve("/local"); ok {
		t.Fatal("a local answer was retained for the daemon")
	}
}

// A retained answer expires even without a replacement request, and a child
// that came with a listing answers only while its parent still names the
// listed directory.
func TestRetainedResolve__ExpiresAndChecksPrefilledParent(t *testing.T) {
	st := covState(t, &Layout{})
	st.resolved["/expired"] = retainedResult{until: time.Now().Add(-time.Second)}
	if _, ok := st.retainedResolve("/expired"); ok {
		t.Fatal("an expired answer was served")
	}
	if _, exists := st.resolved["/expired"]; exists {
		t.Fatal("an expired answer was not deleted")
	}

	child := retainedResult{
		src:       backing{kind: sourceRemote, attr: proto.Attr{Mode: proto.SIFREG, Ino: 3}},
		until:     time.Now().Add(time.Minute),
		parent:    dirID{dev: 1, ino: 10},
		prefilled: true,
	}
	st.resolved["/d/child"] = child
	if _, ok := st.retainedResolve("/d/child"); ok {
		t.Fatal("a prefilled child answered with no confirmed parent")
	}
	st.dirIDs["/d"] = dirFact{id: dirID{dev: 1, ino: 11}}
	if _, ok := st.retainedResolve("/d/child"); ok {
		t.Fatal("a prefilled child answered under a replaced parent")
	}
	st.resolved["/d/child"] = child
	st.dirIDs["/d"] = dirFact{id: dirID{dev: 1, ino: 10}}
	if _, ok := st.retainedResolve("/d/child"); !ok {
		t.Fatal("a prefilled child did not answer under its own parent")
	}
}

// pruneLocked drops expired entries only once a map has grown large enough to
// matter, and never a live one.
func TestPruneLocked__DropsExpiredEntriesWhenMapsGrow(t *testing.T) {
	st := covState(t, &Layout{})
	now := time.Now()
	for i := range 4097 {
		st.resolved[path.Join("/old", strings.Repeat("x", i%4)+string(rune('a'+i%26))+itoaCov(i))] = retainedResult{until: now.Add(-time.Second)}
	}
	st.resolved["/live"] = retainedResult{until: now.Add(time.Minute)}
	for i := range 513 {
		st.listings[dirID{dev: 1, ino: uint64(i)}] = retainedListing{until: now.Add(-time.Second), at: path.Join("/dirs", itoaCov(i))}
	}
	st.listings[dirID{dev: 1, ino: 9000}] = retainedListing{until: now.Add(time.Minute)}
	st.pruneLocked(now)
	if len(st.resolved) != 1 {
		t.Fatalf("prune left %d live resolutions, want only the unexpired one", len(st.resolved))
	}
	if _, ok := st.resolved["/live"]; !ok {
		t.Fatal("prune dropped a live resolution")
	}
	if len(st.listings) != 1 {
		t.Fatalf("prune left %d listings, want only the unexpired one", len(st.listings))
	}
}

func itoaCov(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [8]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}

// retainListing skips names this session created, names the view owns, and
// names without an identity; only a plain daemon child becomes a retained
// answer.
func TestRetainListing__SkipsCreatedCoveredAndIdentitylessNames(t *testing.T) {
	st := covState(t, &Layout{Synthetic: []string{"/d/synthetic"}})
	sent := st.beginRequest()
	id := dirID{dev: 1, ino: 100}
	ents := []proto.DirEntry{
		{Name: "remote", Mode: proto.SIFREG, Attr: proto.Attr{Mode: proto.SIFREG, Ino: 2}},
		{Name: "synthetic", Mode: proto.SIFREG, Attr: proto.Attr{Mode: proto.SIFREG, Ino: 3}},
		{Name: "made", Mode: proto.SIFREG, Attr: proto.Attr{Mode: proto.SIFREG, Ino: 4}, Created: true},
		{Name: "bare", Mode: proto.SIFREG},
	}
	st.retainListing(id, "/d", ents, false, sent)
	if _, ok := st.retainedResolve("/d/remote"); !ok {
		t.Fatal("a plain daemon child was not retained")
	}
	for _, name := range []string{"/d/synthetic", "/d/made", "/d/bare"} {
		if _, ok := st.retainedResolve(name); ok {
			t.Fatalf("%s was retained as a daemon answer", name)
		}
	}

	// A listing produced during a command is not stored at all.
	st2 := covState(t, &Layout{})
	st2.retainListing(id, "/d", ents, true, st2.beginRequest())
	if _, ok := st2.retainedListing(id); ok {
		t.Fatal("a volatile listing was stored")
	}

	// A reply from a previous generation stores nothing.
	st3 := covState(t, &Layout{})
	st3.epoch = 4
	st3.retainListing(id, "/d", ents, false, freshness{epoch: 3, seq: 1})
	if _, ok := st3.retainedListing(id); ok {
		t.Fatal("a listing from a previous generation was stored")
	}

	// A reply older than a stored listing does not replace it.
	st4 := covState(t, &Layout{})
	first := st4.beginRequest()
	kept := []proto.DirEntry{{Name: "first", Mode: proto.SIFREG, Attr: proto.Attr{Mode: proto.SIFREG, Ino: 7}}}
	st4.retainListing(id, "/d", kept, false, first)
	newer := []proto.DirEntry{{Name: "second", Mode: proto.SIFREG, Attr: proto.Attr{Mode: proto.SIFREG, Ino: 8}}}
	st4.retainListing(id, "/d", newer, false, freshness{epoch: st4.epoch, seq: first.seq - 1})
	got, ok := st4.retainedListing(id)
	if !ok || len(got) != 1 || got[0].Name != "first" {
		t.Fatalf("an older listing replaced the stored one: %+v", got)
	}
}

// overlayView reports the current host mode for a declared name, shadows a name
// whose backing is missing, and shadows a local name covered by an exact
// root even when a dynamic rule also matches it.
func TestOverlayView__ShadowsMissingLocalNamesAndCoveredLocalNames(t *testing.T) {
	base := t.TempDir()
	present := covWriteHost(t, base, "present", []byte("x"), 0o640)
	covWriteHost(t, base, "claimed-one", []byte("daemon"), 0o600)
	if err := os.Chmod(present, 0o640); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(base, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	lay := &Layout{
		Local:        staticLocal{roots: []string{base, sub, filepath.Join(base, "missing-sub")}},
		DynamicLocal: []DynamicPattern{{Glob: filepath.Join(base, "claimed-*"), Anchor: base}},
	}
	st := covState(t, lay)
	// The declared entry's mode is read from the host now, not from the
	// snapshot taken when the layout was compiled.
	if err := os.Chmod(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	view := st.overlayView(base, []proto.DirEntry{{Name: "claimed-one", Mode: proto.SIFREG}})
	if !view.shadow["missing-sub"] {
		t.Fatalf("a declared name with no backing was not shadowed: %+v", view)
	}
	if !view.shadow["claimed-one"] {
		t.Fatalf("a name local through the covering exact root was not shadowed: %+v", view)
	}
	mode := uint32(0)
	for _, entry := range view.entries {
		if entry.Name == "sub" {
			mode = entry.Mode
		}
	}
	if mode&0o7777 != 0o700 {
		t.Fatalf("overlay mode for sub = %#o, want 0700", mode&0o7777)
	}

	// With refresh disabled the daemon view stays authoritative.
	noRefresh := covState(t, &Layout{
		DynamicLocal:          []DynamicPattern{{Glob: filepath.Join(base, "claimed-*"), Anchor: base}},
		DisableDynamicRefresh: true,
	})
	view = noRefresh.overlayView(base, []proto.DirEntry{{Name: "claimed-one", Mode: proto.SIFREG}})
	if len(view.shadow) != 0 || len(view.entries) != 0 {
		t.Fatalf("disabled refresh overrode the daemon view: %+v", view)
	}

	// A rule that cannot be installed hides the daemon name rather than
	// exposing remote content under a local claim.
	broken := covState(t, &Layout{DynamicLocal: []DynamicPattern{{
		Glob:   filepath.Join(base, "*"),
		Anchor: "relative-anchor",
	}}})
	view = broken.overlayView(base, []proto.DirEntry{{Name: "task", Mode: proto.SIFDIR}})
	if !view.shadow["task"] {
		t.Fatalf("a name covered by an unappliable rule was not shadowed: %+v", view)
	}
}

// route names the source for every declared kind of entry.
func TestRoute__ClassifiesDeclaredNames(t *testing.T) {
	base := t.TempDir()
	program := covWriteHost(t, base, "program", []byte("x"), 0o755)
	st := covState(t, &Layout{
		HostDirs:       map[string]bool{"/h": true},
		Synthetic:      []string{"/proc"},
		SyntheticFiles: []string{"/sfile"},
		SystemLinks:    map[string]string{"/l": "/t"},
		ExecPaths:      []string{program},
		LocalExec:      func(string) bool { return true },
	})
	cases := []struct {
		filename string
		kind     sourceKind
		relative string
	}{
		{program, sourceHost, ""},
		{"/l", sourceLink, ""},
		{"/h", sourceUnion, ""},
		{"/proc", sourceSynthetic, ""},
		{"/proc/child", sourceSynthetic, ""},
		{"/sfile", sourceSynthetic, ""},
		{"/", sourceUnion, ""},
		{"/nothing", sourceRemote, ""},
	}
	for _, c := range cases {
		r := st.route(c.filename)
		if r.kind != c.kind {
			t.Fatalf("route(%q) kind = %d, want %d", c.filename, r.kind, c.kind)
		}
	}
	// A tree rooted at "/" serves every path with a relative walk.
	whole := covState(t, &Layout{})
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	whole.trees = append(whole.trees, &localTree{prefix: "/", fd: dir})
	r := whole.route("/any/name")
	if r.kind != sourceHost || r.tree == nil || r.relative != "any/name" {
		t.Fatalf("route below a root tree = %+v", r)
	}
}

// dynamicTreeFor finds the nearest matching ancestor and aggregates the rule's
// read-only flag; patternAnchor derives the boundary a glob authorizes.
func TestDynamicTreeForAndPatternAnchor__FindNearestMatch(t *testing.T) {
	st := covState(t, &Layout{DynamicLocal: []DynamicPattern{
		{Glob: "/a/*/b", Anchor: "/a"},
		{Glob: "/a/*/b", Anchor: "/a", ReadOnly: true},
	}})
	if _, _, _, _, ok := st.dynamicTreeFor("relative"); ok {
		t.Fatal("a relative path matched a dynamic rule")
	}
	prefix, anchor, _, readOnly, ok := st.dynamicTreeFor("/a/x/b/c")
	if !ok || prefix != "/a/x/b" || anchor != "/a" || !readOnly {
		t.Fatalf("dynamicTreeFor = %q/%q ro=%v ok=%v", prefix, anchor, readOnly, ok)
	}
	if _, _, _, _, ok := st.dynamicTreeFor("/a/x"); ok {
		t.Fatal("an unmatched path matched a dynamic rule")
	}

	if got := patternAnchor("/a/*/b"); got != "/a" {
		t.Fatalf("patternAnchor(/a/*/b) = %q", got)
	}
	if got := patternAnchor("/a/b"); got != "/a" {
		t.Fatalf("patternAnchor(/a/b) = %q", got)
	}
	if got := patternAnchor("/a/"); got != "/a" {
		t.Fatalf("patternAnchor(/a/) = %q", got)
	}

	if !st.isDynamicRoot("/a/x/b") {
		t.Fatal("the exact match of a dynamic rule was not a dynamic root")
	}
}

// compileChildren lists every declared name under its parent, sorted.
func TestCompileChildren__ListsDeclaredNamesInOrder(t *testing.T) {
	base := t.TempDir()
	program := covWriteHost(t, base, "program", []byte("x"), 0o755)
	synthetic := covState(t, &Layout{
		Synthetic:      []string{"/proc"},
		SyntheticFiles: []string{"/sfile"},
		SystemLinks:    map[string]string{"/link": "/target"},
		ExecPaths:      []string{program},
		LocalExec:      func(string) bool { return true },
	})
	children := synthetic.children["/"]
	names := make([]string, 0, len(children))
	for _, entry := range children {
		names = append(names, entry.Name)
	}
	want := []string{"link", "proc", "sfile", "tmp"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("root children = %v, want %v", names, want)
	}
	if children[0].Mode != proto.SIFLNK|0o777 {
		t.Fatalf("link child mode = %#o", children[0].Mode)
	}
}

// identityIno namespaces an inode and falls back to a path hash when the
// source has no identity; sameIdentity accepts an unknown side.
func TestIdentityInoAndSameIdentity__NamespaceAndUnknownInode(t *testing.T) {
	a := proto.Attr{Mode: proto.SIFREG, Ino: 7, Dev: 2}
	if identityIno("remote", a, "/one") != identityIno("remote", a, "/two") {
		t.Fatal("two names of one daemon inode got different numbers")
	}
	if identityIno("remote", a, "/one") == identityIno("host", a, "/one") {
		t.Fatal("two backends shared an inode number")
	}
	anon := proto.Attr{Mode: proto.SIFREG}
	if identityIno("host", anon, "/one") == identityIno("host", anon, "/two") {
		t.Fatal("two anonymous paths got the same number")
	}
	if !sameIdentity(anon, a) || !sameIdentity(a, anon) {
		t.Fatal("an unknown inode was not accepted")
	}
	if !sameIdentity(a, a) {
		t.Fatal("an identity was not equal to itself")
	}
	other := proto.Attr{Mode: proto.SIFREG, Ino: 8, Dev: 2}
	if sameIdentity(a, other) {
		t.Fatal("different inodes compared equal")
	}
}

// forgetTree drops results at and below one path and keeps its siblings.
func TestForgetTree__DropsOnlyTheSubtree(t *testing.T) {
	st := covState(t, &Layout{})
	sent := st.beginRequest()
	src := backing{kind: sourceRemote, attr: proto.Attr{Mode: proto.SIFDIR, Ino: 5, Dev: 1}}
	st.retainResolve("/d/x", src, false, false, sent)
	st.retainResolve("/d2/y", src, false, false, sent)
	st.retainListing(dirID{dev: 1, ino: 7}, "/d/x", nil, false, sent)
	st.retainListing(dirID{dev: 1, ino: 8}, "/d2/y", nil, false, sent)
	st.forgetTree("/d")
	if _, ok := st.retainedResolve("/d/x"); ok {
		t.Fatal("forgetTree left a result below the removed path")
	}
	if _, ok := st.retainedListing(dirID{dev: 1, ino: 7}); ok {
		t.Fatal("forgetTree left a listing below the removed path")
	}
	if _, ok := st.retainedResolve("/d2/y"); !ok {
		t.Fatal("forgetTree dropped a sibling result")
	}
	if _, ok := st.retainedListing(dirID{dev: 1, ino: 8}); !ok {
		t.Fatal("forgetTree dropped a sibling listing")
	}
}

// A dynamic rule that cannot be applied also refuses rename, symlink and link
// before either side reaches the daemon.
func TestDynamicRefreshFailure__RefusesRemainingMutations(t *testing.T) {
	base := t.TempDir()
	lay := &Layout{DynamicLocal: []DynamicPattern{{
		Glob:   filepath.Join(base, "*"),
		Anchor: "relative-anchor",
	}}}
	remote := covDaemon(t)
	root := covRoot(t, lay, remote)
	name := trimCov(filepath.Join(base, "task"))
	if _, errno := root.Symlink(context.Background(), "target", name, &fuse.EntryOut{}); errno != syscall.EIO {
		t.Fatalf("symlink under an unappliable dynamic rule = %v, want EIO", errno)
	}
	if errno := root.Rename(context.Background(), name, root, "other", 0); errno != syscall.EIO {
		t.Fatalf("rename under an unappliable dynamic rule = %v, want EIO", errno)
	}
	if _, errno := root.Link(context.Background(), &Node{}, name, &fuse.EntryOut{}); errno != syscall.EIO && errno != syscall.EPERM {
		t.Fatalf("link under an unappliable dynamic rule = %v, want a refusal", errno)
	}
	if len(remote.calls) != 0 {
		t.Fatalf("a refused dynamic mutation reached the daemon %d times", len(remote.calls))
	}
}

// Installing a dynamic tree drops retained results that named the new local
// prefix, so the next lookup consults the fresh route.
func TestRefreshDynamicMatched__DropsRetainedResultsAtNewPrefix(t *testing.T) {
	base := t.TempDir()
	st := covState(t, &Layout{DynamicLocal: []DynamicPattern{{Glob: filepath.Join(base, "*"), Anchor: base}}})
	home := filepath.Join(base, "home")
	sent := st.beginRequest()
	src := backing{kind: sourceRemote, attr: proto.Attr{Mode: proto.SIFREG, Ino: 5, Dev: 1}}
	st.retainResolve(home, src, false, false, sent)
	st.retainResolve(filepath.Join(home, "child"), src, false, false, sent)
	st.dirIDs[home] = dirFact{id: dirID{dev: 1, ino: 5}, seq: sent.seq}
	id := dirID{dev: 1, ino: 6}
	st.retainListing(id, home, nil, false, sent)
	if ok, err := st.RefreshDynamicMatched(home); !ok || err != nil {
		t.Fatalf("refresh = ok %v, err %v", ok, err)
	}
	if !st.hasTree(home) {
		t.Fatal("refresh did not install the matching tree")
	}
	if _, ok := st.retainedResolve(home); ok {
		t.Fatal("refresh kept a result at the new local prefix")
	}
	if _, ok := st.retainedResolve(filepath.Join(home, "child")); ok {
		t.Fatal("refresh kept a result below the new local prefix")
	}
	if _, ok := st.retainedListing(id); ok {
		t.Fatal("refresh kept a listing below the new local prefix")
	}
	if _, ok := st.dirIDs[home]; ok {
		t.Fatal("refresh kept a directory identity below the new local prefix")
	}
}
