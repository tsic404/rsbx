package fusefs

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"

	"rsbx/internal/proto"
)

// A symlink in a local tree and a declared structural link both answer with
// their link text; a regular file refuses Readlink with EINVAL.
func TestReadlinkLocalLinks__ReturnTargetAndRejectRegularFile(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "target", []byte("body"), 0o600)
	link := filepath.Join(dir, "link")
	if err := os.Symlink("target", link); err != nil {
		t.Fatal(err)
	}
	root := covRoot(t, &Layout{Local: fixedLocal(dir), SystemLinks: map[string]string{"/struct": "/target"}}, covDaemon(t))

	node, entry := covLookup(t, root, link)
	text, errno := node.Readlink(context.Background())
	if errno != 0 || string(text) != "target" {
		t.Fatalf("local symlink readlink = %q, %v", text, errno)
	}
	if entry.Size != uint64(len("target")) {
		t.Fatalf("symlink size = %d, want %d", entry.Size, len("target"))
	}

	structural, entry := covLookup(t, root, "/struct")
	text, errno = structural.Readlink(context.Background())
	if errno != 0 || string(text) != "/target" || entry.Mode != proto.SIFLNK|0o777 {
		t.Fatalf("structural link = %q mode %#o errno %v", text, entry.Mode, errno)
	}

	regular, _ := covLookup(t, root, file)
	if _, errno := regular.Readlink(context.Background()); errno != syscall.EINVAL {
		t.Fatalf("readlink of a regular file = %v, want EINVAL", errno)
	}
}

// A daemon symlink answers with the daemon's own link text.
func TestReadlinkRemote__ReturnsDaemonTarget(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	if err := os.MkdirAll(remote.host("/proj"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("daemon-target", remote.host("/proj/link")); err != nil {
		t.Fatal(err)
	}
	node, _ := covLookup(t, root, "/proj/link")
	text, errno := node.Readlink(context.Background())
	if errno != 0 || string(text) != "daemon-target" {
		t.Fatalf("remote readlink = %q, %v", text, errno)
	}
	daemonFile(t, remote, "/proj/file", []byte("body"), 0o644)
	fileNode, _ := covLookup(t, root, "/proj/file")
	if _, errno := fileNode.Readlink(context.Background()); errno != syscall.EINVAL {
		t.Fatalf("readlink of a regular daemon file = %v, want EINVAL", errno)
	}
}

// Every malformed or failed daemon readlink reply becomes a concrete errno
// instead of a zero-length success.
func TestReadlinkRemoteReplyFailures__MapToErrno(t *testing.T) {
	remote := covDaemon(t)
	if err := os.MkdirAll(remote.host("/proj"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target", remote.host("/proj/link")); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		hook func(*proto.FxReq, int) (*proto.FxResp, error, bool)
		want syscall.Errno
	}{
		{"nil reply", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, nil, true }, syscall.EIO},
		{"daemon errno", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return covErr(syscall.EACCES), nil, true }, syscall.EACCES},
		{"wrong kind", func(*proto.FxReq, int) (*proto.FxResp, error, bool) {
			return &proto.FxResp{Kind: proto.KData}, nil, true
		}, syscall.EINVAL},
		{"transport", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, syscall.EIO, true }, syscall.EIO},
	}
	for _, c := range cases {
		hook := &covHookRemote{mappedRemote: remote}
		hook.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
			if req.Op == proto.FxReadlink {
				return c.hook(req, nth)
			}
			return nil, nil, false
		}
		root := covRoot(t, &Layout{}, hook)
		node, _ := covLookup(t, root, "/proj/link")
		if _, errno := node.Readlink(context.Background()); errno != c.want {
			t.Fatalf("%s: readlink = %v, want %v", c.name, errno, c.want)
		}
	}
}

// A daemon hard link shares the inode and link count of its source.
func TestLinkRemote__CreatesSecondNameForSameInode(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/one", []byte("shared"), 0o600)
	parent, _ := covLookup(t, root, "/proj")
	one, first := covLookup(t, root, "/proj/one")
	inode, errno := parent.Link(context.Background(), one, "two", &fuse.EntryOut{})
	if errno != 0 {
		t.Fatalf("remote link: %v", errno)
	}
	var out fuse.EntryOut
	in, errno := parent.Lookup(context.Background(), "two", &out)
	if errno != 0 {
		t.Fatalf("lookup linked name: %v", errno)
	}
	parent.AddChild("two", in, true)
	if out.Ino != first.Ino || out.Nlink != 2 {
		t.Fatalf("linked entry ino=%d nlink=%d, want %d/2", out.Ino, out.Nlink, first.Ino)
	}
	if inode.StableAttr().Ino != first.Ino {
		t.Fatalf("Link returned ino %d, want the shared inode %d", inode.StableAttr().Ino, first.Ino)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(remote.host("/proj/two"), &st); err != nil {
		t.Fatal(err)
	}
	if st.Nlink != 2 {
		t.Fatalf("daemon nlink = %d, want 2", st.Nlink)
	}
	if got, err := os.ReadFile(remote.host("/proj/two")); err != nil || string(got) != "shared" {
		t.Fatalf("linked bytes = %q, %v", got, err)
	}
}

// A link that crosses backends is EPERM: a name cannot appear in a tree whose
// inode lives on the other side.
func TestLinkRemoteAcrossBackends__ReturnsEPERM(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "host-file", []byte("host"), 0o600)
	remote := covDaemon(t)
	daemonFile(t, remote, "/proj/one", []byte("remote"), 0o600)
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, remote)

	remoteParent, _ := covLookup(t, root, "/proj")
	remoteOne, _ := covLookup(t, root, "/proj/one")
	hostNode, _ := covLookup(t, root, file)
	hostParent, _ := covLookup(t, root, dir)

	if _, errno := remoteParent.Link(context.Background(), hostNode, "x", &fuse.EntryOut{}); errno != syscall.EPERM {
		t.Fatalf("host target into a remote parent = %v, want EPERM", errno)
	}
	if _, errno := hostParent.Link(context.Background(), remoteOne, "x", &fuse.EntryOut{}); errno != syscall.EPERM {
		t.Fatalf("remote target into a host parent = %v, want EPERM", errno)
	}
	// A target that is not one of this filesystem's nodes is refused before
	// any mutation.
	if _, errno := remoteParent.Link(context.Background(), &fs.Inode{}, "x", &fuse.EntryOut{}); errno != syscall.EPERM {
		t.Fatalf("link with a foreign inode = %v, want EPERM", errno)
	}
	if got, err := os.ReadFile(file); err != nil || string(got) != "host" {
		t.Fatalf("host target changed: %q, %v", got, err)
	}
}

// A daemon refusal of the link request is reported with its errno.
func TestLinkRemoteFailure__ReportsDaemonErrno(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/one", []byte("a"), 0o600)
	daemonFile(t, remote, "/proj/two", []byte("b"), 0o600)
	parent, _ := covLookup(t, root, "/proj")
	one, _ := covLookup(t, root, "/proj/one")
	if _, errno := parent.Link(context.Background(), one, "two", &fuse.EntryOut{}); errno != syscall.EEXIST {
		t.Fatalf("link onto an existing name = %v, want EEXIST", errno)
	}
}

// The attributes a link reply carries come from the daemon; when that stat
// fails the failure is reported instead of a zeroed entry.
func TestLinkRemotePathAttrFailure__ReportsErrno(t *testing.T) {
	remote := &covHookRemote{mappedRemote: covDaemon(t)}
	remote.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
		// Lookup stat'ed /proj (1) and /proj/one (2); the reply's attributes
		// are the third stat.
		if req.Op == proto.FxStat && nth == 3 {
			return covErr(syscall.EIO), nil, true
		}
		return nil, nil, false
	}
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote.mappedRemote, "/proj/one", []byte("a"), 0o600)
	parent, _ := covLookup(t, root, "/proj")
	one, _ := covLookup(t, root, "/proj/one")
	if _, errno := parent.Link(context.Background(), one, "two", &fuse.EntryOut{}); errno != syscall.EIO {
		t.Fatalf("link with a failing attribute reply = %v, want EIO", errno)
	}
}

// A host hard link is created inside the pinned tree and reports the target's
// attributes.
func TestLinkHost__CreatesHardLinkInTree(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "one", []byte("shared"), 0o600)
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	parent, _ := covLookup(t, root, dir)
	one, first := covLookup(t, root, file)
	_, errno := parent.Link(context.Background(), one, "two", &fuse.EntryOut{})
	if errno != 0 {
		t.Fatalf("host link: %v", errno)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(filepath.Join(dir, "two"), &st); err != nil {
		t.Fatal(err)
	}
	if st.Nlink != 2 || st.Ino != uint64(first.Ino) && first.Ino == 0 {
		t.Fatalf("host link stats nlink=%d", st.Nlink)
	}
	var out fuse.EntryOut
	in, errno := parent.Lookup(context.Background(), "two", &out)
	if errno != 0 {
		t.Fatalf("lookup linked name: %v", errno)
	}
	if out.Ino != first.Ino {
		t.Fatalf("host alias ino = %d, want %d", out.Ino, first.Ino)
	}
	parent.AddChild("two", in, true)
}

// A host link that would cross trees, land in a read-only tree, or use a
// symlink as its source is refused with EPERM.
func TestLinkHostAcrossTreesAndReadOnly__ReturnsEPERM(t *testing.T) {
	left, right := t.TempDir(), t.TempDir()
	file := covWriteHost(t, left, "one", []byte("a"), 0o600)
	link := filepath.Join(left, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	root := covRoot(t, &Layout{Local: staticLocal{roots: []string{left, right}}}, covDaemon(t))
	one, _ := covLookup(t, root, file)
	linkNode, _ := covLookup(t, root, link)
	rightParent, _ := covLookup(t, root, right)
	if _, errno := rightParent.Link(context.Background(), one, "cross", &fuse.EntryOut{}); errno != syscall.EPERM {
		t.Fatalf("link across configuration trees = %v, want EPERM", errno)
	}

	readOnlyRoot := covRoot(t, &Layout{Local: readOnlyTree{prefix: left}}, covDaemon(t))
	roParent, _ := covLookup(t, readOnlyRoot, left)
	roOne, _ := covLookup(t, readOnlyRoot, file)
	if _, errno := roParent.Link(context.Background(), roOne, "two", &fuse.EntryOut{}); errno != syscall.EPERM {
		t.Fatalf("link inside a read-only tree = %v, want EPERM", errno)
	}

	// A symlink target has no writable inode of its own.
	leftParent, _ := covLookup(t, root, left)
	if _, errno := leftParent.Link(context.Background(), linkNode, "alias", &fuse.EntryOut{}); errno != syscall.EPERM {
		t.Fatalf("link of a symlink = %v, want EPERM", errno)
	}
}

// A host link whose source was removed after it was pinned reports the
// kernel's ENOENT.
func TestLinkHostMissingSource__ReturnsENOENT(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "one", []byte("a"), 0o600)
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	parent, _ := covLookup(t, root, dir)
	one, _ := covLookup(t, root, file)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if _, errno := parent.Link(context.Background(), one, "two", &fuse.EntryOut{}); errno != syscall.ENOENT {
		t.Fatalf("link of a removed host inode = %v, want ENOENT", errno)
	}
}

// A remote rename moves the daemon name, forgets the old results and repoints
// the child node at the destination.
func TestRenameRemote__MovesNameAndRepointsChild(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/one", []byte("payload"), 0o600)
	parent, _ := covLookup(t, root, "/proj")
	child, _ := covLookup(t, root, "/proj/one")
	if errno := parent.Rename(context.Background(), "one", parent, "two", 0); errno != 0 {
		t.Fatalf("remote rename: %v", errno)
	}
	if _, err := os.Lstat(remote.host("/proj/one")); !os.IsNotExist(err) {
		t.Fatalf("old name survived: %v", err)
	}
	if got, err := os.ReadFile(remote.host("/proj/two")); err != nil || string(got) != "payload" {
		t.Fatalf("new name bytes = %q, %v", got, err)
	}
	if want := "/proj/two"; child.path != want {
		t.Fatalf("renamed child path = %q, want %q", child.path, want)
	}
}

// Rename refuses flags, a foreign new parent, and a daemon failure.
func TestRenameRemote__RejectsFlagsForeignParentAndDaemonFailure(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/one", []byte("payload"), 0o600)
	parent, _ := covLookup(t, root, "/proj")
	if errno := parent.Rename(context.Background(), "one", parent, "two", 1); errno != syscall.EINVAL {
		t.Fatalf("rename with flags = %v, want EINVAL", errno)
	}
	if errno := parent.Rename(context.Background(), "one", &fs.Inode{}, "two", 0); errno != syscall.EPERM {
		t.Fatalf("rename with a foreign parent = %v, want EPERM", errno)
	}
	if errno := parent.Rename(context.Background(), "one", parent, "absent/two", 0); errno != syscall.ENOENT {
		t.Fatalf("rename into a missing directory = %v, want ENOENT", errno)
	}
	if errno := parent.Rename(context.Background(), "gone", parent, "two", 0); errno != syscall.ENOENT {
		t.Fatalf("rename of a missing name = %v, want ENOENT", errno)
	}
}

// A host rename moves bytes between names in the same tree and repoints the
// child; a directory, a read-only tree or a name that vanished is refused.
func TestRenameHost__MovesFileAndRejectsDirectoriesReadOnlyAndMissing(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "one", []byte("payload"), 0o600)
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	parent, _ := covLookup(t, root, dir)
	child, _ := covLookup(t, root, file)
	if errno := parent.Rename(context.Background(), "one", parent, "two", 0); errno != 0 {
		t.Fatalf("host rename: %v", errno)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "two")); err != nil || string(got) != "payload" {
		t.Fatalf("host rename bytes = %q, %v", got, err)
	}
	if want := filepath.Join(dir, "two"); child.path != want {
		t.Fatalf("renamed host child path = %q, want %q", child.path, want)
	}
	// A configured subtree root is a directory the view owns: renaming the
	// name that holds it would move every later operation, so it is refused.
	nested := filepath.Join(dir, "nested")
	if err := os.Mkdir(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	nestedRoot := covRoot(t, &Layout{Local: fixedLocal(dir), HostDirs: map[string]bool{nested: true}}, covDaemon(t))
	outer, _ := covLookup(t, nestedRoot, dir)
	inner, _ := covLookup(t, nestedRoot, nested)
	if errno := outer.Rename(context.Background(), "nested", inner, "child", 0); errno != syscall.EROFS {
		t.Fatalf("rename of a declared directory = %v, want EROFS", errno)
	}
	if errno := parent.Rename(context.Background(), "gone", parent, "other", 0); errno != syscall.ENOENT {
		t.Fatalf("rename of a missing host name = %v, want ENOENT", errno)
	}

	readOnly := covRoot(t, &Layout{Local: readOnlyTree{prefix: dir}}, covDaemon(t))
	roParent, _ := covLookup(t, readOnly, dir)
	if errno := roParent.Rename(context.Background(), "two", roParent, "three", 0); errno != syscall.EROFS {
		t.Fatalf("rename in a read-only host tree = %v, want EROFS", errno)
	}
}

// A rename that crosses configuration trees is EXDEV; synthetic and union
// names are read-only.
func TestRenameAcrossTreesAndReadOnlyKinds__ReturnEXDEVOrEROFS(t *testing.T) {
	left, right := t.TempDir(), t.TempDir()
	covWriteHost(t, left, "one", []byte("payload"), 0o600)
	root := covRoot(t, &Layout{Local: staticLocal{roots: []string{left, right}}}, covDaemon(t))
	leftParent, _ := covLookup(t, root, left)
	rightParent, _ := covLookup(t, root, right)
	if errno := leftParent.Rename(context.Background(), "one", rightParent, "two", 0); errno != syscall.EXDEV {
		t.Fatalf("rename across trees = %v, want EXDEV", errno)
	}

	synthetic := covRoot(t, &Layout{Synthetic: []string{"/proc"}, HostDirs: map[string]bool{"/u": true, "/v": true}}, covDaemon(t))
	proc, _ := covLookup(t, synthetic, "/proc")
	if errno := proc.Rename(context.Background(), "a", proc, "b", 0); errno != syscall.EROFS {
		t.Fatalf("rename inside a synthetic directory = %v, want EROFS", errno)
	}
	// Two declared union names are the one pair whose routes agree while
	// neither side is a tree this view may write.
	if errno := synthetic.Rename(context.Background(), "u", synthetic, "v", 0); errno != syscall.EROFS {
		t.Fatalf("rename between union directories = %v, want EROFS", errno)
	}
}

// Create on a remote tree opens a daemon descriptor under the requested mode
// and the returned handle writes to it.
func TestCreateRemote__CreatesDaemonFileWithModeAndHandle(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/keep", []byte("x"), 0o600)
	parent, _ := covLookup(t, root, "/proj")
	inode, h, fuseFlags, errno := parent.Create(context.Background(), "new", uint32(os.O_RDWR|os.O_CREATE), 0o640, &fuse.EntryOut{})
	if errno != 0 {
		t.Fatalf("remote create: %v", errno)
	}
	if fuseFlags&fuse.FOPEN_DIRECT_IO == 0 {
		t.Fatalf("remote create offered a page cache: flags=%#x", fuseFlags)
	}
	node := inode.Operations().(*Node)
	if _, errno := node.Write(context.Background(), h, []byte("payload"), 0); errno != 0 {
		t.Fatalf("write through created handle: %v", errno)
	}
	if errno := h.(*handle).Release(context.Background()); errno != 0 {
		t.Fatalf("release created handle: %v", errno)
	}
	if got, err := os.ReadFile(remote.host("/proj/new")); err != nil || string(got) != "payload" {
		t.Fatalf("created daemon bytes = %q, %v", got, err)
	}
	if mode, _, _ := covHostMode(t, remote.host("/proj/new")); mode&0o7777 != 0o640 {
		t.Fatalf("created mode = %#o, want 0640", mode&0o7777)
	}

	if _, _, _, errno := parent.Create(context.Background(), "absent/child", uint32(os.O_WRONLY|os.O_CREATE), 0o600, &fuse.EntryOut{}); errno != syscall.ENOENT {
		t.Fatalf("create under a missing daemon directory = %v, want ENOENT", errno)
	}
}

// Create on a writable host tree makes the file with the caller's mode and a
// live descriptor.
func TestCreateHost__CreatesFileAndDescribesErrors(t *testing.T) {
	dir := t.TempDir()
	readOnlyDir := t.TempDir()
	root := covRoot(t, &Layout{Local: staticLocal{roots: []string{dir, readOnlyDir}}}, covDaemon(t))
	parent, _ := covLookup(t, root, dir)
	inode, h, _, errno := parent.Create(context.Background(), "new", uint32(os.O_WRONLY|os.O_CREATE), 0o640, &fuse.EntryOut{})
	if errno != 0 {
		t.Fatalf("host create: %v", errno)
	}
	if _, errno := inode.Operations().(*Node).Write(context.Background(), h, []byte("host-bytes"), 0); errno != 0 {
		t.Fatalf("write through host create: %v", errno)
	}
	h.(*handle).Release(context.Background())
	if got, err := os.ReadFile(filepath.Join(dir, "new")); err != nil || string(got) != "host-bytes" {
		t.Fatalf("host created bytes = %q, %v", got, err)
	}
	if mode, _, _ := covHostMode(t, filepath.Join(dir, "new")); mode&0o7777 != 0o640 {
		t.Fatalf("host created mode = %#o, want 0640", mode&0o7777)
	}
	// A name that climbs out of the tree lands on a structural ancestor the
	// view owns, so it is refused rather than created on the host.
	if _, _, _, errno := parent.Create(context.Background(), "..", uint32(os.O_WRONLY|os.O_CREATE), 0o600, &fuse.EntryOut{}); errno != syscall.EROFS {
		t.Fatalf("create escaping its tree = %v, want EROFS", errno)
	}

	readOnly := covRoot(t, &Layout{Local: readOnlyTree{prefix: readOnlyDir}}, covDaemon(t))
	roParent, _ := covLookup(t, readOnly, readOnlyDir)
	if _, _, _, errno := roParent.Create(context.Background(), "blocked", uint32(os.O_WRONLY|os.O_CREATE), 0o600, &fuse.EntryOut{}); errno != syscall.EROFS {
		t.Fatalf("create in a read-only tree = %v, want EROFS", errno)
	}
}

// Create over a declared mount point and over a structural link is EROFS; a
// new synthetic name is a read-only placeholder with no bytes behind it.
func TestCreateSyntheticAndReadOnlyKinds__ReturnPlaceholdersOrEROFS(t *testing.T) {
	root := covRoot(t, &Layout{
		Synthetic:      []string{"/proc"},
		SyntheticFiles: []string{"/sfile"},
		HostDirs:       map[string]bool{"/u": true},
		SystemLinks:    map[string]string{"/sl": "/target"},
	}, covDaemon(t))
	if _, _, _, errno := root.Create(context.Background(), "sfile", uint32(os.O_WRONLY|os.O_CREATE), 0o600, &fuse.EntryOut{}); errno != syscall.EEXIST {
		t.Fatalf("create over an existing synthetic file = %v, want EEXIST", errno)
	}
	if _, _, _, errno := root.Create(context.Background(), "u", uint32(os.O_WRONLY|os.O_CREATE), 0o600, &fuse.EntryOut{}); errno != syscall.EROFS {
		t.Fatalf("create at a union name = %v, want EROFS", errno)
	}
	if _, _, _, errno := root.Create(context.Background(), "sl", uint32(os.O_WRONLY|os.O_CREATE), 0o600, &fuse.EntryOut{}); errno != syscall.EROFS {
		t.Fatalf("create at a structural link = %v, want EROFS", errno)
	}

	proc, _ := covLookup(t, root, "/proc")
	inode, h, _, errno := proc.Create(context.Background(), "placeholder", uint32(os.O_WRONLY|os.O_CREATE), 0o600, &fuse.EntryOut{})
	if errno != 0 {
		t.Fatalf("create inside a synthetic directory: %v", errno)
	}
	node := inode.Operations().(*Node)
	if node.src.attr.Mode != proto.SIFREG|0o600 {
		t.Fatalf("synthetic placeholder mode = %#o", node.src.attr.Mode)
	}
	if _, errno := node.Write(context.Background(), h, []byte("x"), 0); errno != syscall.EROFS {
		t.Fatalf("write to a synthetic placeholder = %v, want EROFS", errno)
	}
	buf := make([]byte, 8)
	result, errno := node.Read(context.Background(), h, buf, 0)
	if errno != 0 {
		t.Fatalf("read of a synthetic placeholder: %v", errno)
	}
	if data, status := result.Bytes(buf); status != fuse.OK || len(data) != 0 {
		t.Fatalf("placeholder served %q, status %v", data, status)
	}
}

// A remote mkdir creates the daemon directory with the caller's mode and a
// cached child; refusals carry the daemon's errno.
func TestMkdirRemote__CreatesDirectoryAndMapsFailures(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/keep", []byte("x"), 0o600)
	parent, _ := covLookup(t, root, "/proj")
	inode, errno := parent.Mkdir(context.Background(), "sub", 0o750, &fuse.EntryOut{})
	if errno != 0 {
		t.Fatalf("remote mkdir: %v", errno)
	}
	if inode.Operations().(*Node).src.kind != sourceRemote {
		t.Fatalf("remote mkdir returned source kind %d", inode.Operations().(*Node).src.kind)
	}
	if mode, _, _ := covHostMode(t, remote.host("/proj/sub")); mode&0o7777 != 0o750 {
		t.Fatalf("daemon directory mode = %#o, want 0750", mode&0o7777)
	}
	if _, errno := parent.Mkdir(context.Background(), "sub", 0o750, &fuse.EntryOut{}); errno != syscall.EEXIST {
		t.Fatalf("mkdir over an existing daemon directory = %v, want EEXIST", errno)
	}
	if _, errno := parent.Mkdir(context.Background(), "absent/child", 0o755, &fuse.EntryOut{}); errno != syscall.ENOENT {
		t.Fatalf("mkdir under a missing daemon directory = %v, want ENOENT", errno)
	}
}

// A host mkdir creates the directory inside the pinned tree with the caller's
// exact mode; a read-only tree and an existing name are refused.
func TestMkdirHost__CreatesDirectoryAndRejectsReadOnlyOrExisting(t *testing.T) {
	dir := t.TempDir()
	readOnlyDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "occupied"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := covRoot(t, &Layout{Local: staticLocal{roots: []string{dir, readOnlyDir}}}, covDaemon(t))
	parent, _ := covLookup(t, root, dir)
	if _, errno := parent.Mkdir(context.Background(), "created", 0o751, &fuse.EntryOut{}); errno != 0 {
		t.Fatalf("host mkdir: %v", errno)
	}
	if mode, _, _ := covHostMode(t, filepath.Join(dir, "created")); mode&0o7777 != 0o751 {
		t.Fatalf("host directory mode = %#o, want 0751", mode&0o7777)
	}
	if _, errno := parent.Mkdir(context.Background(), "occupied", 0o755, &fuse.EntryOut{}); !errorsIsExist(errno) {
		t.Fatalf("mkdir over an existing file = %v, want EEXIST", errno)
	}

	readOnly := covRoot(t, &Layout{Local: readOnlyTree{prefix: readOnlyDir}}, covDaemon(t))
	roParent, _ := covLookup(t, readOnly, readOnlyDir)
	if _, errno := roParent.Mkdir(context.Background(), "blocked", 0o755, &fuse.EntryOut{}); errno != syscall.EROFS {
		t.Fatalf("mkdir in a read-only host tree = %v, want EROFS", errno)
	}
}

func errorsIsExist(errno syscall.Errno) bool {
	return errno == syscall.EEXIST || errno == syscall.ENOTDIR
}

// Mkdir over a declared mount point, union or structural link is EROFS; a new
// synthetic directory is a read-only placeholder.
func TestMkdirSyntheticAndReadOnlyKinds__ReturnPlaceholderOrEROFS(t *testing.T) {
	root := covRoot(t, &Layout{
		Synthetic:   []string{"/proc"},
		HostDirs:    map[string]bool{"/u": true},
		SystemLinks: map[string]string{"/sl": "/target"},
	}, covDaemon(t))
	if _, errno := root.Mkdir(context.Background(), "proc", 0o755, &fuse.EntryOut{}); errno != syscall.EEXIST {
		t.Fatalf("mkdir over a declared mount point = %v, want EEXIST", errno)
	}
	if _, errno := root.Mkdir(context.Background(), "u", 0o755, &fuse.EntryOut{}); errno != syscall.EROFS {
		t.Fatalf("mkdir at a union name = %v, want EROFS", errno)
	}
	if _, errno := root.Mkdir(context.Background(), "sl", 0o755, &fuse.EntryOut{}); errno != syscall.EROFS {
		t.Fatalf("mkdir at a structural link = %v, want EROFS", errno)
	}
	proc, _ := covLookup(t, root, "/proc")
	inode, errno := proc.Mkdir(context.Background(), "placeholder", 0o700, &fuse.EntryOut{})
	if errno != 0 {
		t.Fatalf("mkdir inside a synthetic directory: %v", errno)
	}
	if mode := inode.Operations().(*Node).src.attr.Mode; mode != proto.SIFDIR|0o700 {
		t.Fatalf("synthetic directory mode = %#o, want S_IFDIR|0700", mode)
	}
}

// A daemon symlink is created with the requested text and answers through
// Readlink; an existing name is refused.
func TestSymlinkRemote__CreatesDaemonLinkAndRejectsExistingName(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/keep", []byte("x"), 0o600)
	parent, _ := covLookup(t, root, "/proj")
	if _, errno := parent.Symlink(context.Background(), "somewhere", "link", &fuse.EntryOut{}); errno != 0 {
		t.Fatalf("remote symlink: %v", errno)
	}
	if got, err := os.Readlink(remote.host("/proj/link")); err != nil || got != "somewhere" {
		t.Fatalf("daemon link = %q, %v", got, err)
	}
	if _, errno := parent.Symlink(context.Background(), "again", "link", &fuse.EntryOut{}); errno != syscall.EEXIST {
		t.Fatalf("symlink over an existing name = %v, want EEXIST", errno)
	}
}

// A host symlink is created inside the tree and read back through the view; a
// read-only tree and an existing name are refused.
func TestSymlinkHost__CreatesLinkAndRejectsReadOnlyOrExisting(t *testing.T) {
	dir := t.TempDir()
	readOnlyDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "occupied"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := covRoot(t, &Layout{Local: staticLocal{roots: []string{dir, readOnlyDir}}}, covDaemon(t))
	parent, _ := covLookup(t, root, dir)
	if _, errno := parent.Symlink(context.Background(), "../target", "link", &fuse.EntryOut{}); errno != 0 {
		t.Fatalf("host symlink: %v", errno)
	}
	if got, err := os.Readlink(filepath.Join(dir, "link")); err != nil || got != "../target" {
		t.Fatalf("host link = %q, %v", got, err)
	}
	node, _ := covLookup(t, root, filepath.Join(dir, "link"))
	if text, errno := node.Readlink(context.Background()); errno != 0 || string(text) != "../target" {
		t.Fatalf("readlink of the created link = %q, %v", text, errno)
	}
	if _, errno := parent.Symlink(context.Background(), "again", "occupied", &fuse.EntryOut{}); !errorsIsExist(errno) {
		t.Fatalf("symlink over an existing host name = %v, want EEXIST", errno)
	}

	readOnly := covRoot(t, &Layout{Local: readOnlyTree{prefix: readOnlyDir}}, covDaemon(t))
	roParent, _ := covLookup(t, readOnly, readOnlyDir)
	if _, errno := roParent.Symlink(context.Background(), "target", "link", &fuse.EntryOut{}); errno != syscall.EROFS {
		t.Fatalf("symlink in a read-only tree = %v, want EROFS", errno)
	}
}

// Symlink on a declared mount point or union directory is EROFS.
func TestSymlinkReadOnlyKinds__ReturnEROFS(t *testing.T) {
	root := covRoot(t, &Layout{Synthetic: []string{"/proc"}, HostDirs: map[string]bool{"/u": true}}, covDaemon(t))
	proc, _ := covLookup(t, root, "/proc")
	if _, errno := proc.Symlink(context.Background(), "t", "link", &fuse.EntryOut{}); errno != syscall.EROFS {
		t.Fatalf("symlink under a synthetic directory = %v, want EROFS", errno)
	}
	if _, errno := root.Symlink(context.Background(), "t", "u", &fuse.EntryOut{}); errno != syscall.EROFS {
		t.Fatalf("symlink at a union name = %v, want EROFS", errno)
	}
}

// Unlink removes exactly one remote name and reports the daemon's refusals.
func TestUnlinkRemote__RemovesFileAndMapsRefusals(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/file", []byte("x"), 0o600)
	daemonFile(t, remote, "/proj/sub/child", []byte("y"), 0o600)
	parent, _ := covLookup(t, root, "/proj")
	if errno := parent.Unlink(context.Background(), "file"); errno != 0 {
		t.Fatalf("remote unlink: %v", errno)
	}
	if _, err := os.Lstat(remote.host("/proj/file")); !os.IsNotExist(err) {
		t.Fatalf("remote name survived unlink: %v", err)
	}
	if errno := parent.Unlink(context.Background(), "gone"); errno != syscall.ENOENT {
		t.Fatalf("unlink of a missing remote name = %v, want ENOENT", errno)
	}
	if errno := parent.Unlink(context.Background(), "sub"); errno != syscall.EISDIR {
		t.Fatalf("unlink of a remote directory = %v, want EISDIR", errno)
	}
}

// Unlink on a host tree removes the name through the pinned parent and refuses
// read-only trees.
func TestUnlinkHost__RemovesNameAndRejectsReadOnly(t *testing.T) {
	dir := t.TempDir()
	readOnlyDir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("x"), 0o600)
	covWriteHost(t, readOnlyDir, "keep", []byte("x"), 0o600)
	root := covRoot(t, &Layout{Local: staticLocal{roots: []string{dir, readOnlyDir}}}, covDaemon(t))
	parent, _ := covLookup(t, root, dir)
	if errno := parent.Unlink(context.Background(), "file"); errno != 0 {
		t.Fatalf("host unlink: %v", errno)
	}
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		t.Fatalf("host name survived unlink: %v", err)
	}
	if errno := parent.Unlink(context.Background(), "gone"); errno != syscall.ENOENT {
		t.Fatalf("unlink of a missing host name = %v, want ENOENT", errno)
	}

	readOnly := covRoot(t, &Layout{Local: readOnlyTree{prefix: readOnlyDir}}, covDaemon(t))
	roParent, _ := covLookup(t, readOnly, readOnlyDir)
	if errno := roParent.Unlink(context.Background(), "keep"); errno != syscall.EROFS {
		t.Fatalf("unlink in a read-only host tree = %v, want EROFS", errno)
	}
}

// Unlink of a synthetic placeholder or a structural link is EROFS.
func TestUnlinkReadOnlyKinds__ReturnEROFS(t *testing.T) {
	root := covRoot(t, &Layout{
		SyntheticFiles: []string{"/.helpers/helper"},
		SystemLinks:    map[string]string{"/sl": "/target"},
	}, covDaemon(t))
	if errno := root.Unlink(context.Background(), ".helpers/helper"); errno != syscall.EROFS {
		t.Fatalf("unlink of a synthetic file = %v, want EROFS", errno)
	}
	if errno := root.Unlink(context.Background(), "sl"); errno != syscall.EROFS {
		t.Fatalf("unlink of a structural link = %v, want EROFS", errno)
	}
}

// Rmdir removes an empty remote directory and reports ENOTEMPTY for a used one.
func TestRmdirRemote__RemovesEmptyDirectoryAndRefusesNonEmpty(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/sub/child", []byte("y"), 0o600)
	daemonFile(t, remote, "/proj/empty/keep", []byte("y"), 0o600)
	parent, _ := covLookup(t, root, "/proj")
	if errno := parent.Rmdir(context.Background(), "sub"); errno != syscall.ENOTEMPTY {
		t.Fatalf("rmdir of a non-empty daemon directory = %v, want ENOTEMPTY", errno)
	}
	if err := os.Remove(remote.host("/proj/empty/keep")); err != nil {
		t.Fatal(err)
	}
	if errno := parent.Rmdir(context.Background(), "empty"); errno != 0 {
		t.Fatalf("rmdir of an empty daemon directory: %v", errno)
	}
	if _, err := os.Lstat(remote.host("/proj/empty")); !os.IsNotExist(err) {
		t.Fatalf("daemon directory survived rmdir: %v", err)
	}
	if errno := parent.Rmdir(context.Background(), "gone"); errno != syscall.ENOENT {
		t.Fatalf("rmdir of a missing daemon directory = %v, want ENOENT", errno)
	}
}

// Rmdir on a host tree removes an empty directory, refuses a non-empty one and
// refuses a read-only tree.
func TestRmdirHost__RemovesEmptyDirectoryAndRejectsReadOnly(t *testing.T) {
	dir := t.TempDir()
	readOnlyDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "used"), 0o755); err != nil {
		t.Fatal(err)
	}
	covWriteHost(t, dir, "used/child", []byte("x"), 0o600)
	root := covRoot(t, &Layout{Local: staticLocal{roots: []string{dir, readOnlyDir}}}, covDaemon(t))
	parent, _ := covLookup(t, root, dir)
	if errno := parent.Rmdir(context.Background(), "used"); errno != syscall.ENOTEMPTY {
		t.Fatalf("rmdir of a non-empty host directory = %v, want ENOTEMPTY", errno)
	}
	if errno := parent.Rmdir(context.Background(), "empty"); errno != 0 {
		t.Fatalf("rmdir of an empty host directory: %v", errno)
	}
	if _, err := os.Lstat(filepath.Join(dir, "empty")); !os.IsNotExist(err) {
		t.Fatalf("host directory survived rmdir: %v", err)
	}
	if errno := parent.Rmdir(context.Background(), "gone"); errno != syscall.ENOENT {
		t.Fatalf("rmdir of a missing host directory = %v, want ENOENT", errno)
	}

	readOnly := covRoot(t, &Layout{Local: readOnlyTree{prefix: readOnlyDir}}, covDaemon(t))
	roParent, _ := covLookup(t, readOnly, readOnlyDir)
	if errno := roParent.Rmdir(context.Background(), "keep"); errno != syscall.EROFS {
		t.Fatalf("rmdir in a read-only host tree = %v, want EROFS", errno)
	}
}

// Rmdir of a synthetic placeholder succeeds (the launcher owns it) while a
// union name is read-only.
func TestRmdirSyntheticAndUnion__SucceedOrEROFS(t *testing.T) {
	root := covRoot(t, &Layout{Synthetic: []string{"/proc"}, HostDirs: map[string]bool{"/u": true}}, covDaemon(t))
	proc, _ := covLookup(t, root, "/proc")
	if errno := proc.Rmdir(context.Background(), "mount"); errno != 0 {
		t.Fatalf("rmdir of a synthetic child = %v, want success", errno)
	}
	if errno := root.Rmdir(context.Background(), "u"); errno != syscall.EROFS {
		t.Fatalf("rmdir of a union name = %v, want EROFS", errno)
	}
}

// A dynamic rule that cannot be applied stops the mutation instead of falling
// through to the daemon.
func TestDynamicRefreshFailure__RefusesMutationAndLookup(t *testing.T) {
	base := t.TempDir()
	lay := &Layout{DynamicLocal: []DynamicPattern{{
		Glob:   filepath.Join(base, "*", "home"),
		Anchor: "relative-anchor",
	}}}
	root := covRoot(t, lay, covDaemon(t))
	home := filepath.Join(base, "task", "home")
	name := strings.TrimPrefix(home, "/")
	if _, errno := root.Mkdir(context.Background(), name, 0o755, &fuse.EntryOut{}); errno != syscall.EIO {
		t.Fatalf("mkdir under an unappliable dynamic rule = %v, want EIO", errno)
	}
	if _, _, _, errno := root.Create(context.Background(), name, uint32(os.O_WRONLY|os.O_CREATE), 0o600, &fuse.EntryOut{}); errno != syscall.EIO {
		t.Fatalf("create under an unappliable dynamic rule = %v, want EIO", errno)
	}
	if errno := root.Unlink(context.Background(), name); errno != syscall.EIO {
		t.Fatalf("unlink under an unappliable dynamic rule = %v, want EIO", errno)
	}
	if errno := root.Rmdir(context.Background(), name); errno != syscall.EIO {
		t.Fatalf("rmdir under an unappliable dynamic rule = %v, want EIO", errno)
	}
	if _, errno := root.Lookup(context.Background(), name, &fuse.EntryOut{}); errno != syscall.EIO {
		t.Fatalf("lookup under an unappliable dynamic rule = %v, want EIO", errno)
	}
}

// A dynamic anchor that names a non-directory is a configuration error the
// operation reports instead of resolving the daemon's same-named entry.
func TestDynamicAnchorNonDirectory__ReportsNotADirectory(t *testing.T) {
	base := t.TempDir()
	anchor := covWriteHost(t, base, "anchor", []byte("not a directory"), 0o600)
	lay := &Layout{DynamicLocal: []DynamicPattern{{
		Glob:   filepath.Join(anchor, "*"),
		Anchor: anchor,
	}}}
	root := covRoot(t, lay, covDaemon(t))
	if _, errno := root.Lookup(context.Background(), strings.TrimPrefix(filepath.Join(anchor, "x"), "/"), &fuse.EntryOut{}); errno != syscall.ENOTDIR {
		t.Fatalf("lookup under a file anchor = %v, want ENOTDIR", errno)
	}
}
