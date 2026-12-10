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

	"rsbx/internal/fsremote"
	"rsbx/internal/proto"
)

// covDaemon returns a real daemon over a fresh tree. Its server is closed when
// the test ends.
func covDaemon(t *testing.T) *mappedRemote {
	t.Helper()
	srv := fsremote.NewServer()
	t.Cleanup(func() { srv.Close() })
	return &mappedRemote{server: srv, root: t.TempDir()}
}

// covRoot compiles a layout against remote and registers the node filesystem
// the child inodes need.
func covRoot(t *testing.T, lay *Layout, remote Remote) *Node {
	t.Helper()
	lay.Remote = remote
	root := NewRoot(lay)
	if err := root.Err(); err != nil {
		root.Close()
		t.Fatal(err)
	}
	fs.NewNodeFS(root, &fs.Options{})
	t.Cleanup(func() { root.Close() })
	return root
}

// covHookRemote delegates to a real daemon and lets a test answer or fail one
// request. nth counts calls of that operation only, so a test can leave the
// lookups alone and fail the mutation that follows.
type covHookRemote struct {
	*mappedRemote
	mu    sync.Mutex
	count map[byte]int
	hook  func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool)
}

func (r *covHookRemote) Do(req *proto.FxReq) (*proto.FxResp, error) {
	r.mu.Lock()
	if r.count == nil {
		r.count = map[byte]int{}
	}
	r.count[req.Op]++
	nth := r.count[req.Op]
	hook := r.hook
	r.mu.Unlock()
	if hook != nil {
		if resp, err, handled := hook(req, nth); handled {
			return resp, err
		}
	}
	return r.mappedRemote.Do(req)
}

func (r *covHookRemote) callsOf(op byte) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.count[op]
}

// covErr is a daemon failure reply carrying the kernel's errno.
func covErr(errno syscall.Errno) *proto.FxResp {
	return &proto.FxResp{Kind: proto.KErr, Errno: uint32(errno), Err: errno.Error()}
}

func covLookup(t *testing.T, root *Node, p string) (*Node, fuse.EntryOut) {
	t.Helper()
	return lookupNode(t, root, p)
}

func covWriteHost(t *testing.T, dir, name string, data []byte, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func covHostMode(t *testing.T, p string) (mode uint32, size int64, ino uint64) {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Lstat(p, &st); err != nil {
		t.Fatal(err)
	}
	return st.Mode, st.Size, st.Ino
}

// Setattr on a remote node with no open handle reaches the daemon through a
// descriptor it opens, applies exactly the requested metadata, and answers with
// the fresh attributes.
func TestSetattrRemoteWithoutHandle__AppliesModeSizeAndTimes(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/file", []byte("0123456789"), 0o600)
	node, _ := covLookup(t, root, "/proj/file")

	in := &fuse.SetAttrIn{}
	in.Valid, in.Mode = fuse.FATTR_MODE, 0o640
	var out fuse.AttrOut
	if errno := node.Setattr(context.Background(), nil, in, &out); errno != 0 {
		t.Fatalf("chmod via path: %v", errno)
	}
	if mode, _, _ := covHostMode(t, remote.host("/proj/file")); mode&0o7777 != 0o640 {
		t.Fatalf("daemon mode = %#o, want 0640", mode&0o7777)
	}
	if out.Mode != proto.SIFREG|0o640 {
		t.Fatalf("reply mode = %#o, want S_IFREG|0640", out.Mode)
	}

	in = &fuse.SetAttrIn{}
	in.Valid, in.Size = fuse.FATTR_SIZE, 4
	if errno := node.Setattr(context.Background(), nil, in, &out); errno != 0 {
		t.Fatalf("truncate via path: %v", errno)
	}
	if _, size, _ := covHostMode(t, remote.host("/proj/file")); size != 4 {
		t.Fatalf("daemon size = %d, want 4", size)
	}
	if out.Size != 4 {
		t.Fatalf("reply size = %d, want 4", out.Size)
	}
	if got, err := os.ReadFile(remote.host("/proj/file")); err != nil || string(got) != "0123" {
		t.Fatalf("daemon bytes = %q, %v", got, err)
	}

	// Explicit timestamps travel as nanoseconds and land exactly.
	in = &fuse.SetAttrIn{}
	in.Valid = fuse.FATTR_ATIME | fuse.FATTR_MTIME
	in.Atime, in.Atimensec = 1500000000, 123456789
	in.Mtime, in.Mtimensec = 1600000000, 987654321
	if errno := node.Setattr(context.Background(), nil, in, &out); errno != 0 {
		t.Fatalf("utimes via path: %v", errno)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(remote.host("/proj/file"), &st); err != nil {
		t.Fatal(err)
	}
	if st.Atim.Sec != 1500000000 || st.Atim.Nsec != 123456789 {
		t.Fatalf("atime = %d.%09d", st.Atim.Sec, st.Atim.Nsec)
	}
	if st.Mtim.Sec != 1600000000 || st.Mtim.Nsec != 987654321 {
		t.Fatalf("mtime = %d.%09d", st.Mtim.Sec, st.Mtim.Nsec)
	}
	if out.Atime != 1500000000 || out.Mtime != 1600000000 {
		t.Fatalf("reply times = %d/%d", out.Atime, out.Mtime)
	}

	// A now-relative request shares one captured timestamp between both sides.
	before := time.Now().Add(-2 * time.Second)
	in = &fuse.SetAttrIn{}
	in.Valid = fuse.FATTR_ATIME | fuse.FATTR_ATIME_NOW | fuse.FATTR_MTIME | fuse.FATTR_MTIME_NOW
	if errno := node.Setattr(context.Background(), nil, in, &out); errno != 0 {
		t.Fatalf("utimes now via path: %v", errno)
	}
	if err := syscall.Stat(remote.host("/proj/file"), &st); err != nil {
		t.Fatal(err)
	}
	if st.Atim.Sec < before.Unix() || st.Mtim.Sec < before.Unix() {
		t.Fatalf("now timestamps were not captured now: atime=%v mtime=%v", st.Atim, st.Mtim)
	}
}

// A remote chown is refused explicitly: the daemon's inode belongs to another
// machine, and reporting success without changing it would lie.
func TestSetattrRemoteOwnership__ReturnsENOTSUPWithoutTouchingDaemon(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/file", []byte("body"), 0o600)
	node, _ := covLookup(t, root, "/proj/file")
	before, _, _ := covHostMode(t, remote.host("/proj/file"))

	var out fuse.AttrOut
	in := &fuse.SetAttrIn{}
	in.Valid, in.Uid = fuse.FATTR_UID, uint32(os.Getuid())
	if errno := node.Setattr(context.Background(), nil, in, &out); errno != syscall.ENOTSUP {
		t.Fatalf("remote chown via path = %v, want ENOTSUP", errno)
	}
	in = &fuse.SetAttrIn{}
	in.Valid, in.Gid = fuse.FATTR_GID, uint32(os.Getgid())
	if errno := node.Setattr(context.Background(), nil, in, &out); errno != syscall.ENOTSUP {
		t.Fatalf("remote chgrp via path = %v, want ENOTSUP", errno)
	}
	if after, _, _ := covHostMode(t, remote.host("/proj/file")); after != before {
		t.Fatalf("mode changed by a refused chown: %#o -> %#o", before, after)
	}
}

// Setattr on an open remote descriptor truncates and chmods the descriptor's
// own inode, then answers with its fresh attributes.
func TestSetattrRemoteHandle__AppliesSizeAndModeThroughDescriptor(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/file", []byte("0123456789"), 0o600)
	node, _ := covLookup(t, root, "/proj/file")
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer h.(*handle).Release(context.Background())

	in := &fuse.SetAttrIn{}
	in.Valid, in.Size = fuse.FATTR_SIZE, 3
	var out fuse.AttrOut
	if errno := node.Setattr(context.Background(), h, in, &out); errno != 0 {
		t.Fatalf("truncate through handle: %v", errno)
	}
	if _, size, _ := covHostMode(t, remote.host("/proj/file")); size != 3 {
		t.Fatalf("daemon size = %d, want 3", size)
	}
	in = &fuse.SetAttrIn{}
	in.Valid, in.Mode = fuse.FATTR_MODE, 0o700
	if errno := node.Setattr(context.Background(), h, in, &out); errno != 0 {
		t.Fatalf("chmod through handle: %v", errno)
	}
	if mode, _, _ := covHostMode(t, remote.host("/proj/file")); mode&0o7777 != 0o700 {
		t.Fatalf("daemon mode = %#o, want 0700", mode&0o7777)
	}
	if out.Mode != proto.SIFREG|0o700 || out.Size != 3 {
		t.Fatalf("reply attrs = %#o size %d", out.Mode, out.Size)
	}
	in = &fuse.SetAttrIn{}
	in.Valid, in.Uid = fuse.FATTR_UID, uint32(os.Getuid())
	if errno := node.Setattr(context.Background(), h, in, &out); errno != syscall.ENOTSUP {
		t.Fatalf("remote chown through handle = %v, want ENOTSUP", errno)
	}
}

// A path replaced after the lookup is ESTALE: the metadata change must not
// land on the file that inherited the name.
func TestSetattrRemoteAfterReplacement__ReturnsESTALE(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/held", []byte("original"), 0o600)
	node, _ := covLookup(t, root, "/proj/held")
	daemonFile(t, remote, "/proj/replacement", []byte("replacement"), 0o600)
	if err := os.Rename(remote.host("/proj/replacement"), remote.host("/proj/held")); err != nil {
		t.Fatal(err)
	}
	in := &fuse.SetAttrIn{}
	in.Valid, in.Size = fuse.FATTR_SIZE, 0
	var out fuse.AttrOut
	if errno := node.Setattr(context.Background(), nil, in, &out); errno != syscall.ESTALE {
		t.Fatalf("setattr after replacement = %v, want ESTALE", errno)
	}
	if got, err := os.ReadFile(remote.host("/proj/held")); err != nil || string(got) != "replacement" {
		t.Fatalf("replacement was modified: %q, %v", got, err)
	}
}

// A remote node whose name is gone reports the daemon's ENOENT, not a silent
// success.
func TestSetattrRemoteMissingName__ReturnsENOENT(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/file", []byte("body"), 0o600)
	node, _ := covLookup(t, root, "/proj/file")
	if err := os.Remove(remote.host("/proj/file")); err != nil {
		t.Fatal(err)
	}
	in := &fuse.SetAttrIn{}
	in.Valid, in.Mode = fuse.FATTR_MODE, 0o600
	var out fuse.AttrOut
	if errno := node.Setattr(context.Background(), nil, in, &out); errno != syscall.ENOENT {
		t.Fatalf("setattr on a removed name = %v, want ENOENT", errno)
	}
}

// A daemon failure during the mutation is reported with its errno and leaves
// the inode unchanged.
func TestSetattrRemoteMutationFailure__MapsDaemonErrno(t *testing.T) {
	remote := &covHookRemote{mappedRemote: covDaemon(t)}
	remote.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
		if req.Op == proto.FxFchmod {
			return covErr(syscall.EACCES), nil, true
		}
		return nil, nil, false
	}
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote.mappedRemote, "/proj/file", []byte("body"), 0o600)
	node, _ := covLookup(t, root, "/proj/file")
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer h.(*handle).Release(context.Background())
	in := &fuse.SetAttrIn{}
	in.Valid, in.Mode = fuse.FATTR_MODE, 0o777
	var out fuse.AttrOut
	if errno := node.Setattr(context.Background(), h, in, &out); errno != syscall.EACCES {
		t.Fatalf("failed remote chmod = %v, want EACCES", errno)
	}
	if mode, _, _ := covHostMode(t, remote.host("/proj/file")); mode&0o7777 != 0o600 {
		t.Fatalf("mode changed despite the daemon failure: %#o", mode&0o7777)
	}
}

// Setattr on a structural union directory opens the daemon's directory and
// reports the kernel's EISDIR instead of pretending the metadata changed.
func TestSetattrUnionDirectory__ReturnsDaemonErrno(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{HostDirs: map[string]bool{"/u": true}}, remote)
	if err := os.MkdirAll(remote.host("/u"), 0o755); err != nil {
		t.Fatal(err)
	}
	node, _ := covLookup(t, root, "/u")
	in := &fuse.SetAttrIn{}
	in.Valid, in.Size = fuse.FATTR_SIZE, 1
	var out fuse.AttrOut
	if errno := node.Setattr(context.Background(), nil, in, &out); errno != syscall.EISDIR {
		t.Fatalf("setattr on a union directory = %v, want EISDIR", errno)
	}
}

// A synthetic mount point is read-only: metadata changes never reach the
// launcher's bind target.
func TestSetattrSyntheticPlaceholder__ReturnsEROFS(t *testing.T) {
	root := covRoot(t, &Layout{SyntheticFiles: []string{"/.helpers/helper"}}, covDaemon(t))
	node, _ := covLookup(t, root, "/.helpers/helper")
	in := &fuse.SetAttrIn{}
	in.Valid, in.Mode = fuse.FATTR_MODE, 0o755
	var out fuse.AttrOut
	if errno := node.Setattr(context.Background(), nil, in, &out); errno != syscall.EROFS {
		t.Fatalf("setattr on a synthetic file = %v, want EROFS", errno)
	}
}

// Setattr on a writable host tree applies size, mode, timestamps and the
// owner's own ids to the pinned inode.
func TestSetattrHostWithoutHandle__AppliesMetadata(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("0123456789"), 0o600)
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	node, _ := covLookup(t, root, file)

	in := &fuse.SetAttrIn{}
	in.Valid, in.Size = fuse.FATTR_SIZE, 5
	var out fuse.AttrOut
	if errno := node.Setattr(context.Background(), nil, in, &out); errno != 0 {
		t.Fatalf("host truncate: %v", errno)
	}
	if _, size, _ := covHostMode(t, file); size != 5 {
		t.Fatalf("host size = %d, want 5", size)
	}
	in = &fuse.SetAttrIn{}
	in.Valid, in.Mode = fuse.FATTR_MODE, 0o640
	if errno := node.Setattr(context.Background(), nil, in, &out); errno != 0 {
		t.Fatalf("host chmod: %v", errno)
	}
	if mode, _, _ := covHostMode(t, file); mode&0o7777 != 0o640 {
		t.Fatalf("host mode = %#o, want 0640", mode&0o7777)
	}
	in = &fuse.SetAttrIn{}
	in.Valid = fuse.FATTR_ATIME | fuse.FATTR_MTIME
	in.Atime, in.Mtime = 1700000000, 1700000100
	if errno := node.Setattr(context.Background(), nil, in, &out); errno != 0 {
		t.Fatalf("host utimes: %v", errno)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(file, &st); err != nil {
		t.Fatal(err)
	}
	if st.Atim.Sec != 1700000000 || st.Mtim.Sec != 1700000100 {
		t.Fatalf("host times = %v/%v", st.Atim, st.Mtim)
	}
	in = &fuse.SetAttrIn{}
	in.Valid, in.Uid, in.Gid = fuse.FATTR_UID|fuse.FATTR_GID, uint32(os.Getuid()), uint32(os.Getgid())
	if errno := node.Setattr(context.Background(), nil, in, &out); errno != 0 {
		t.Fatalf("host chown to own ids: %v", errno)
	}
	if out.Mode != proto.SIFREG|0o640 || out.Size != 5 {
		t.Fatalf("reply attrs = %#o size %d", out.Mode, out.Size)
	}
}

// A read-only host tree, a symlink and a declared asset all refuse metadata
// changes with EROFS.
func TestSetattrHostReadOnlyTargets__ReturnEROFS(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("body"), 0o600)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	root := covRoot(t, &Layout{Local: readOnlyTree{prefix: dir}}, covDaemon(t))
	for _, p := range []string{file, link} {
		node, _ := covLookup(t, root, p)
		in := &fuse.SetAttrIn{}
		in.Valid, in.Mode = fuse.FATTR_MODE, 0o600
		var out fuse.AttrOut
		if errno := node.Setattr(context.Background(), nil, in, &out); errno != syscall.EROFS {
			t.Fatalf("setattr %s in a read-only tree = %v, want EROFS", p, errno)
		}
	}
}

// A host node whose backing disappeared between creation and the metadata
// request reports ENOENT rather than creating the file.
func TestSetattrHostMissingBacking__ReturnsENOENT(t *testing.T) {
	dir := t.TempDir()
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	parent, _ := covLookup(t, root, dir)
	inode, f, _, errno := parent.Create(context.Background(), "gone", uint32(os.O_WRONLY|os.O_CREATE), 0o600, &fuse.EntryOut{})
	if errno != 0 {
		t.Fatal(errno)
	}
	f.(*handle).Release(context.Background())
	node := inode.Operations().(*Node)
	if err := os.Remove(filepath.Join(dir, "gone")); err != nil {
		t.Fatal(err)
	}
	in := &fuse.SetAttrIn{}
	in.Valid, in.Mode = fuse.FATTR_MODE, 0o600
	var out fuse.AttrOut
	if errno := node.Setattr(context.Background(), nil, in, &out); errno != syscall.ENOENT {
		t.Fatalf("setattr on a missing host backing = %v, want ENOENT", errno)
	}
}

// Metadata through an open host descriptor uses the descriptor itself, and a
// handle opened without write intent refuses the change.
func TestSetattrHostHandle__AppliesAndRefusesReadOnly(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("0123456789"), 0o600)
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	node, _ := covLookup(t, root, file)
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer h.(*handle).Release(context.Background())
	in := &fuse.SetAttrIn{}
	in.Valid, in.Size = fuse.FATTR_SIZE, 2
	var out fuse.AttrOut
	if errno := node.Setattr(context.Background(), h, in, &out); errno != 0 {
		t.Fatalf("host handle truncate: %v", errno)
	}
	in = &fuse.SetAttrIn{}
	in.Valid, in.Mode = fuse.FATTR_MODE, 0o640
	if errno := node.Setattr(context.Background(), h, in, &out); errno != 0 {
		t.Fatalf("host handle chmod: %v", errno)
	}
	in = &fuse.SetAttrIn{}
	in.Valid = fuse.FATTR_MTIME
	in.Mtime = 1700000200
	if errno := node.Setattr(context.Background(), h, in, &out); errno != 0 {
		t.Fatalf("host handle utimes: %v", errno)
	}
	in = &fuse.SetAttrIn{}
	in.Valid, in.Uid, in.Gid = fuse.FATTR_UID|fuse.FATTR_GID, uint32(os.Getuid()), uint32(os.Getgid())
	if errno := node.Setattr(context.Background(), h, in, &out); errno != 0 {
		t.Fatalf("host handle chown: %v", errno)
	}
	if mode, size, _ := covHostMode(t, file); mode&0o7777 != 0o640 || size != 2 {
		t.Fatalf("host after handle setattr mode=%#o size=%d", mode&0o7777, size)
	}

	// A handle from a read-only tree is refused before any fd call.
	readOnly, _ := covLookup(t, covRoot(t, &Layout{Local: readOnlyTree{prefix: dir}}, covDaemon(t)), file)
	ro, _, errno := readOnly.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer ro.(*handle).Release(context.Background())
	in = &fuse.SetAttrIn{}
	in.Valid, in.Mode = fuse.FATTR_MODE, 0o600
	if errno := readOnly.Setattr(context.Background(), ro, in, &out); errno != syscall.EROFS {
		t.Fatalf("setattr through a read-only handle = %v, want EROFS", errno)
	}
}

// A phantom handle (a synthetic mount point) refuses metadata changes.
func TestSetattrPhantomHandle__ReturnsEROFS(t *testing.T) {
	root := covRoot(t, &Layout{SyntheticFiles: []string{"/.helpers/helper"}}, covDaemon(t))
	node, _ := covLookup(t, root, "/.helpers/helper")
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer h.(*handle).Release(context.Background())
	in := &fuse.SetAttrIn{}
	in.Valid, in.Mode = fuse.FATTR_MODE, 0o644
	var out fuse.AttrOut
	if errno := node.Setattr(context.Background(), h, in, &out); errno != syscall.EROFS {
		t.Fatalf("setattr on a phantom handle = %v, want EROFS", errno)
	}
}

// A gid-only Setattr applies the requested group and leaves the owner alone.
//
// The kernel sends FATTR_GID without FATTR_UID, and the chown behind Setattr
// reads the unmentioned owner as the -1 sentinel, not 0: a zero uid means
// root, so filling the owner with 0 would either take the file from its owner
// (root) or fail with EPERM. The daemon side refuses ownership changes
// outright (ENOTSUP), so there is no request encoding to inspect here; the
// ownership the call leaves on the host object is the observable. The target
// group is one this process may name that differs from the file's current
// group, so a no-op Setattr answering with the original attributes fails.
func TestSetattrGidOnly__KeepsUidAndAppliesGroup(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("x"), 0o600)
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	node, _ := covLookup(t, root, file)

	var before syscall.Stat_t
	if err := syscall.Stat(file, &before); err != nil {
		t.Fatal(err)
	}
	wantGid := covDistinctGid(t, before.Gid)
	// The owner may chgrp to a group it belongs to, but a user namespace can
	// leave such a group unmapped. Check the host prerequisite here so only a
	// Setattr that ignores the request fails below.
	if err := syscall.Chown(file, -1, int(wantGid)); err != nil {
		t.Skipf("host does not let this process chgrp to %d: %v", wantGid, err)
	}

	h, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer h.(*handle).Release(context.Background())

	for _, form := range []struct {
		name   string
		handle fs.FileHandle
	}{
		{"handle", h},
		{"path", nil},
	} {
		// Each form starts from the original group so a skipped chown cannot
		// hide behind the group the previous form applied.
		if err := syscall.Chown(file, -1, int(before.Gid)); err != nil {
			t.Fatalf("reset group before the %s form: %v", form.name, err)
		}
		in := &fuse.SetAttrIn{SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_GID, Owner: fuse.Owner{Gid: wantGid}}}
		var out fuse.AttrOut
		if errno := node.Setattr(context.Background(), form.handle, in, &out); errno != 0 {
			t.Fatalf("gid-only setattr through a %s = %v", form.name, errno)
		}
		if out.Uid != before.Uid || out.Gid != wantGid {
			t.Fatalf("%s form answered uid %d gid %d, want uid %d gid %d", form.name, out.Uid, out.Gid, before.Uid, wantGid)
		}
		var after syscall.Stat_t
		if err := syscall.Stat(file, &after); err != nil {
			t.Fatal(err)
		}
		if after.Uid != before.Uid || after.Gid != wantGid {
			t.Fatalf("%s form left uid %d gid %d, want uid %d gid %d", form.name, after.Uid, after.Gid, before.Uid, wantGid)
		}
	}
}

// covDistinctGid returns a group the process may chgrp to that differs from
// current. A host that offers none cannot tell an applied group change from a
// no-op, so the caller must skip rather than assert the original group back.
func covDistinctGid(t *testing.T, current uint32) uint32 {
	t.Helper()
	if os.Geteuid() == 0 {
		// Root may name any group; avoid root's own group so the change is
		// visible on a file root created.
		if current == 0 {
			return 1
		}
		return 0
	}
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatalf("list groups: %v", err)
	}
	for _, gid := range groups {
		if uint32(gid) != current {
			return uint32(gid)
		}
	}
	t.Skipf("no group other than %d this process may chgrp to", current)
	return 0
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
