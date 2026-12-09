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
