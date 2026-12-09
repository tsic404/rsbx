package fusefs

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"

	"rsbx/internal/proto"
)

// Readdir on a file names ENOTDIR instead of returning an empty stream.
func TestReaddirOnFile__ReturnsENOTDIR(t *testing.T) {
	remote := covDaemon(t)
	daemonFile(t, remote, "/proj/file", []byte("x"), 0o600)
	node, _ := covLookup(t, covRoot(t, &Layout{}, remote), "/proj/file")
	if _, errno := node.Readdir(context.Background()); errno != syscall.ENOTDIR {
		t.Fatalf("readdir of a file = %v, want ENOTDIR", errno)
	}
}

// A compiled asset whose pinned descriptor was closed reports the stat failure
// instead of an attribute set.
func TestGetattrAssetWithClosedDescriptor__ReportsStatFailure(t *testing.T) {
	dir := t.TempDir()
	program := covWriteHost(t, dir, "program", []byte("bytes"), 0o755)
	root := covRoot(t, &Layout{ExecPaths: []string{program}, LocalExec: func(string) bool { return true }}, covDaemon(t))
	node, _ := covLookup(t, root, program)
	if err := node.src.host.file.Close(); err != nil {
		t.Fatal(err)
	}
	var out fuse.AttrOut
	if errno := node.Getattr(context.Background(), nil, &out); errno == 0 {
		t.Fatal("getattr of a closed pinned asset reported success")
	}
}

// A host directory the process may not read cannot be opened for listing.
func TestOpendirWithoutReadPermission__ReturnsEACCES(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read any directory")
	}
	base := t.TempDir()
	locked := filepath.Join(base, "locked")
	if err := os.Mkdir(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	root := covRoot(t, &Layout{Local: fixedLocal(base)}, covDaemon(t))
	node, _ := covLookup(t, root, locked)
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o755) })
	if _, _, errno := node.OpendirHandle(context.Background(), uint32(os.O_RDONLY)); errno != syscall.EACCES {
		t.Fatalf("opendir without read permission = %v, want EACCES", errno)
	}
}

// A host listing reports the type bits of a symlink, a directory and a regular
// file from the dirent itself.
func TestHostListing__ReportsEachEntryType(t *testing.T) {
	dir := t.TempDir()
	covWriteHost(t, dir, "file", []byte("x"), 0o600)
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("file", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	node, _ := covLookup(t, root, dir)
	for name, want := range map[string]uint32{
		"file": proto.SIFREG,
		"sub":  proto.SIFDIR,
		"link": proto.SIFLNK,
	} {
		mode, ok := listedMode(t, node, name)
		if !ok || kind(mode) != want {
			t.Fatalf("%s listed mode = %#o (present %v), want %#o", name, mode, ok, want)
		}
	}
}

// A union listing replaces the daemon's entry for a name this view owns with
// the host entry, so a directory is not advertised as a daemon file.
func TestUnionListing__ReplacesDaemonEntryWithHostEntry(t *testing.T) {
	base := t.TempDir()
	local := filepath.Join(base, "localtree")
	if err := os.Mkdir(local, 0o755); err != nil {
		t.Fatal(err)
	}
	remote := covDaemon(t)
	daemonFile(t, remote, filepath.Join(base, "localtree"), []byte("daemon"), 0o600)
	if err := os.MkdirAll(remote.host(base), 0o755); err != nil {
		t.Fatal(err)
	}
	root := covRoot(t, &Layout{Local: staticLocal{roots: []string{local}}, HostDirs: map[string]bool{base: true}}, remote)
	node, _ := covLookup(t, root, base)
	mode, ok := listedMode(t, node, "localtree")
	if !ok {
		t.Fatal("union listing dropped the declared local name")
	}
	if kind(mode) != proto.SIFDIR || mode&0o7777 != 0o755 {
		t.Fatalf("union listing served mode %#o, want the host directory's S_IFDIR|0755", mode)
	}
}

// A Getlk on a descriptor the kernel refuses reports the failure.
func TestGetlkClosedDescriptor__ReportsFailure(t *testing.T) {
	file := covWriteHost(t, t.TempDir(), "file", []byte("x"), 0o600)
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	lk := fuse.FileLock{Typ: syscall.F_WRLCK, Start: 0, End: 0}
	var out fuse.FileLock
	if errno := (&Node{}).Getlk(context.Background(), &handle{fd: f}, 1, &lk, 0, &out); errno == 0 {
		t.Fatal("getlk on a closed descriptor reported success")
	}
}

// A shared flock request maps to LOCK_SH.
func TestSetlkFlockShared__Succeeds(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("x"), 0o600)
	node, _ := covLookup(t, covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t)), file)
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer h.(*handle).Release(context.Background())
	shared := fuse.FileLock{Typ: syscall.F_RDLCK}
	if errno := node.Setlk(context.Background(), h, 1, &shared, fuse.LK_FLOCK); errno != 0 {
		t.Fatalf("shared flock = %v", errno)
	}
}

// A gid-only Setattr fills the unmentioned owner with -1 rather than leaving a
// zero uid, through both the descriptor and the path form.
func TestSetattrGidOnly__KeepsUidAndAppliesGroup(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("x"), 0o600)
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	node, _ := covLookup(t, root, file)
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer h.(*handle).Release(context.Background())
	in := &fuse.SetAttrIn{SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_GID, Owner: fuse.Owner{Gid: uint32(os.Getgid())}}}
	var out fuse.AttrOut
	if errno := node.Setattr(context.Background(), h, in, &out); errno != 0 {
		t.Fatalf("gid-only setattr through a handle = %v", errno)
	}
	if errno := node.Setattr(context.Background(), nil, in, &out); errno != 0 {
		t.Fatalf("gid-only setattr through a path = %v", errno)
	}
}

// A daemon failure on the truncation or timestamp step of Setattr is reported
// with its errno.
func TestSetattrRemoteSteps__ReportDaemonFailure(t *testing.T) {
	remote := covDaemon(t)
	daemonFile(t, remote, "/proj/file", []byte("0123456789"), 0o600)
	for _, c := range []struct {
		name string
		op   byte
		in   *fuse.SetAttrIn
	}{
		{"truncate", proto.FxFtruncate, &fuse.SetAttrIn{SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_SIZE, Size: 2}}},
		{"times", proto.FxFutimes, &fuse.SetAttrIn{SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_MTIME, Mtime: 1700000000}}},
	} {
		hook := &covHookRemote{mappedRemote: remote}
		hook.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
			if req.Op == c.op {
				return covErr(syscall.EACCES), nil, true
			}
			return nil, nil, false
		}
		node, _ := covLookup(t, covRoot(t, &Layout{}, hook), "/proj/file")
		h, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
		if errno != 0 {
			t.Fatal(errno)
		}
		var out fuse.AttrOut
		if errno := node.Setattr(context.Background(), h, c.in, &out); errno != syscall.EACCES {
			t.Fatalf("%s step failure = %v, want EACCES", c.name, errno)
		}
		h.(*handle).Release(context.Background())
	}
}

// Mkdir under a component that is a file reports ENOTDIR before creating
// anything, and a post-mkdir stat failure is reported.
func TestMkdirHostBlockedAncestorAndRemoteStatFailure__ReportErrno(t *testing.T) {
	dir := t.TempDir()
	covWriteHost(t, dir, "blocking", []byte("x"), 0o600)
	hostRoot := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	parent, _ := covLookup(t, hostRoot, dir)
	if _, errno := parent.Mkdir(context.Background(), "blocking/child", 0o755, &fuse.EntryOut{}); errno != syscall.ENOTDIR {
		t.Fatalf("mkdir below a regular file = %v, want ENOTDIR", errno)
	}

	remote := covDaemon(t)
	daemonFile(t, remote, "/proj/keep", []byte("x"), 0o600)
	hook := &covHookRemote{mappedRemote: remote}
	hook.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
		// The parent lookup stat'ed /proj (1); the stat after the mkdir is 2.
		if req.Op == proto.FxStat && nth == 2 {
			return covErr(syscall.EIO), nil, true
		}
		return nil, nil, false
	}
	remoteParent, _ := covLookup(t, covRoot(t, &Layout{}, hook), "/proj")
	if _, errno := remoteParent.Mkdir(context.Background(), "new", 0o755, &fuse.EntryOut{}); errno != syscall.EIO {
		t.Fatalf("mkdir whose post-stat failed = %v, want EIO", errno)
	}
}

// Link refuses a target that is not one of this filesystem's nodes.
func TestLinkForeignTarget__ReturnsEPERM(t *testing.T) {
	remote := covDaemon(t)
	daemonFile(t, remote, "/proj/one", []byte("x"), 0o600)
	parent, _ := covLookup(t, covRoot(t, &Layout{}, remote), "/proj")
	if _, errno := parent.Link(context.Background(), &fs.Inode{}, "x", &fuse.EntryOut{}); errno != syscall.EPERM {
		t.Fatalf("link with a foreign target = %v, want EPERM", errno)
	}
}

// pinAnchor reports a symlink loop instead of authorizing whatever it resolves
// to.
func TestPinAnchorSymlinkLoop__ReturnsError(t *testing.T) {
	base := t.TempDir()
	loop := filepath.Join(base, "loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pinAnchor(filepath.Join(loop, "child")); err == nil {
		t.Fatal("pinAnchor followed a symlink loop")
	}
	if got := patternAnchor("/a/*"); got != "/a" {
		t.Fatalf("patternAnchor(/a/*) = %q, want /a", got)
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

// A listing reply older than a retained child answer does not replace it.
func TestRetainListing__KeepsNewerChildAnswer(t *testing.T) {
	st := covState(t, &Layout{})
	sent := st.beginRequest()
	id := dirID{dev: 1, ino: 10}
	st.retainResolve("/d/x", backing{kind: sourceRemote, attr: proto.Attr{Mode: proto.SIFREG, Ino: 7}}, false, false, sent)
	older := freshness{epoch: st.epoch, seq: sent.seq - 1}
	st.retainListing(id, "/d", []proto.DirEntry{{Name: "x", Mode: proto.SIFREG, Attr: proto.Attr{Mode: proto.SIFREG, Ino: 9}}}, false, older)
	got, ok := st.retainedResolve("/d/x")
	if !ok || got.attr.Ino != 7 {
		t.Fatalf("an older listing reply replaced the newer child answer: ino=%d ok=%v", got.attr.Ino, ok)
	}
}

// Repeated separators are skipped by the tree walk and by the parent creator.
func TestLocalTreeEmptyComponents__AreSkipped(t *testing.T) {
	base := t.TempDir()
	tree := openLocalTree(base, false)
	if tree.err != nil {
		t.Fatal(tree.err)
	}
	defer tree.fd.Close()
	if err := os.Mkdir(filepath.Join(base, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	parent, name, err := tree.parent("dir//leaf")
	if err != nil || name != "leaf" {
		t.Fatalf("parent(dir//leaf) = %q, %v", name, err)
	}
	parent.Close()
	if err := tree.ensureParent("dir//leaf"); err != nil {
		t.Fatalf("ensureParent(dir//leaf) = %v", err)
	}
	if fi, err := os.Stat(filepath.Join(base, "dir")); err != nil || !fi.IsDir() {
		t.Fatalf("ensureParent did not create dir: %v", err)
	}
}

// Closing a host object whose fallback parent descriptor already failed reports
// the join of those failures.
func TestHostObjectCloseParentError__ReportsIt(t *testing.T) {
	dir := t.TempDir()
	parent, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := parent.Close(); err != nil {
		t.Fatal(err)
	}
	host := &hostObject{parent: parent}
	if err := host.close(); err == nil {
		t.Fatal("close of an already closed parent descriptor reported success")
	}
	if err := host.close(); err != nil {
		t.Fatalf("second close = %v, want nil", err)
	}
}

// A chown to another owner is refused by the kernel and reported as EPERM.
func TestSetattrHostChownToAnotherOwner__ReturnsEPERM(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may change ownership")
	}
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("x"), 0o600)
	node, _ := covLookup(t, covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t)), file)
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer h.(*handle).Release(context.Background())
	in := &fuse.SetAttrIn{SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_UID, Owner: fuse.Owner{Uid: 0}}}
	var out fuse.AttrOut
	if errno := node.Setattr(context.Background(), h, in, &out); errno != syscall.EPERM {
		t.Fatalf("chown to root = %v, want EPERM", errno)
	}
}
