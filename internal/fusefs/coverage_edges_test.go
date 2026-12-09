package fusefs

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/hanwen/go-fuse/v2/fuse"

	"rsbx/internal/proto"
)

// Setattr through an open descriptor reports each failed descriptor operation
// instead of claiming the metadata changed.
func TestSetattrHostHandleDescriptorErrors__ReturnConcreteErrno(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("bytes"), 0o600)
	closed, err := os.OpenFile(file, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	node := &Node{lay: &Layout{}}
	h := &handle{fd: closed, path: file}
	cases := []struct {
		name string
		in   *fuse.SetAttrIn
	}{
		{"size", &fuse.SetAttrIn{SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_SIZE, Size: 1}}},
		{"mode", &fuse.SetAttrIn{SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_MODE, Mode: 0o600}}},
		{"owner", &fuse.SetAttrIn{SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_UID, Owner: fuse.Owner{Uid: uint32(os.Getuid())}}}},
		{"times", &fuse.SetAttrIn{SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_MTIME, Mtime: 1700000000}}},
	}
	for _, c := range cases {
		var out fuse.AttrOut
		if errno := node.Setattr(context.Background(), h, c.in, &out); errno == 0 {
			t.Fatalf("%s through a closed descriptor reported success", c.name)
		}
	}
}

// fsync of a descriptor that cannot be synced is reported; the two errors the
// kernel uses to say "this object has nothing to sync" are accepted.
func TestFsyncAndFsyncdir__AcceptUnsupportedAndReportClosed(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	pipe := &handle{fd: writer}
	if errno := (&Node{}).Fsync(context.Background(), pipe, 0); errno != 0 {
		t.Fatalf("fsync of a pipe = %v, want success", errno)
	}
	if errno := pipe.Fsyncdir(context.Background(), 0); errno != 0 {
		t.Fatalf("fsyncdir of a pipe = %v, want success", errno)
	}

	f, err := os.CreateTemp(t.TempDir(), "closed")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if errno := (&Node{}).Fsync(context.Background(), &handle{fd: f}, 0); errno == 0 {
		t.Fatal("fsync of a closed descriptor reported success")
	}
	if errno := (&handle{fd: f}).Fsyncdir(context.Background(), 0); errno == 0 {
		t.Fatal("fsyncdir of a closed descriptor reported success")
	}
}

// A host object whose descriptor was closed underneath it reports the failure
// from stat and from close instead of silently succeeding.
func TestHostObjectClosedDescriptor__ReportsStatAndCloseErrors(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("bytes"), 0o600)
	host, err := openHostAsset(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := host.file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := host.stat(); err == nil {
		t.Fatal("stat of a closed descriptor reported success")
	}
	if err := host.close(); err == nil {
		t.Fatal("close of an already closed descriptor reported success")
	}
	if err := host.close(); err != nil {
		t.Fatalf("second close = %v, want nil", err)
	}

	if _, err := duplicateFile(host.file); err == nil {
		t.Fatal("duplicateFile accepted a nil descriptor")
	}
	closed, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	if _, err := duplicateFile(closed); err == nil {
		t.Fatal("duplicateFile accepted a closed descriptor")
	}
}

// openHostAsset rejects a missing parent directory, a directory, and a symlink
// whose target cannot be resolved.
func TestOpenHostAsset__RejectsUnusableAssets(t *testing.T) {
	base := t.TempDir()
	if _, err := openHostAsset(filepath.Join(base, "missing", "file")); err == nil {
		t.Fatal("openHostAsset accepted a missing parent directory")
	}
	if _, err := openHostAsset(base); err == nil {
		t.Fatal("openHostAsset accepted a directory")
	}
	broken := filepath.Join(base, "broken")
	if err := os.Symlink(filepath.Join(base, "absent"), broken); err != nil {
		t.Fatal(err)
	}
	if _, err := openHostAsset(broken); err == nil {
		t.Fatal("openHostAsset accepted a broken alias")
	}
}

// pinResolvedAnchor reports a component that is a regular file instead of
// walking through it.
func TestPinResolvedAnchor__ReportsNonDirectoryComponent(t *testing.T) {
	base := t.TempDir()
	file := covWriteHost(t, base, "file", []byte("x"), 0o600)
	if _, _, err := pinResolvedAnchor(filepath.Join(file, "child")); err == nil {
		t.Fatal("pinResolvedAnchor walked through a regular file")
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

// metaErr reports an unusable daemon reply as EIO and the daemon's errno when
// it carries one.
func TestMetaErr__MapsNilReplyAndErrno(t *testing.T) {
	remote := covDaemon(t)
	cases := []struct {
		name string
		hook func(*proto.FxReq, int) (*proto.FxResp, error, bool)
		want syscall.Errno
	}{
		{"nil reply", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, nil, true }, syscall.EIO},
		{"daemon errno", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return covErr(syscall.EEXIST), nil, true }, syscall.EEXIST},
		{"transport", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, syscall.EIO, true }, syscall.EIO},
	}
	for _, c := range cases {
		hook := &covHookRemote{mappedRemote: remote}
		hook.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
			if req.Op == proto.FxMkdir {
				return c.hook(req, nth)
			}
			return nil, nil, false
		}
		root := covRoot(t, &Layout{}, hook)
		if _, errno := root.Mkdir(context.Background(), "new", 0o755, &fuse.EntryOut{}); errno != c.want {
			t.Fatalf("%s: mkdir = %v, want %v", c.name, errno, c.want)
		}
	}
}

// A host link whose source lost its backing after creation reports ENOENT from
// the metadata lookup.
func TestLinkHostWithoutBacking__ReturnsENOENT(t *testing.T) {
	dir := t.TempDir()
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	parent, _ := covLookup(t, root, dir)
	inode, h, _, errno := parent.Create(context.Background(), "gone", uint32(os.O_WRONLY|os.O_CREATE), 0o600, &fuse.EntryOut{})
	if errno != 0 {
		t.Fatal(errno)
	}
	h.(*handle).Release(context.Background())
	if err := os.Remove(filepath.Join(dir, "gone")); err != nil {
		t.Fatal(err)
	}
	if _, errno := parent.Link(context.Background(), inode.Operations().(*Node), "alias", &fuse.EntryOut{}); errno != syscall.ENOENT {
		t.Fatalf("link of a host node without backing = %v, want ENOENT", errno)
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

// The fsyncdir error path maps a real descriptor failure and keeps the
// placeholder success explicit.
func TestFsyncdirErrors__MapDescriptorAndDaemonFailures(t *testing.T) {
	dir := t.TempDir()
	f, err := os.CreateTemp(dir, "closed")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if errno := (&handle{fd: f}).Fsyncdir(context.Background(), 0); errno == 0 {
		t.Fatal("fsyncdir of a closed descriptor reported success")
	}
	if errno := (&handle{phantom: true}).Fsyncdir(context.Background(), 0); errno != 0 {
		t.Fatalf("fsyncdir of a phantom = %v", errno)
	}
	var h hostObject
	if err := h.close(); err != nil {
		t.Fatalf("close of an empty host object = %v", err)
	}
}
