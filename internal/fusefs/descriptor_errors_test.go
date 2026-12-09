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
