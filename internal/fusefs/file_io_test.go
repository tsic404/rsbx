package fusefs

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/hanwen/go-fuse/v2/fuse"

	"rsbx/internal/proto"
)

// Open on a synthetic mount point, a union directory and a structural link is
// refused with the kind's own errno; a synthetic file is a read-only
// placeholder.
func TestOpenReadOnlyKinds__ReturnEISDIREROFSAndELOOP(t *testing.T) {
	root := covRoot(t, &Layout{
		Synthetic:      []string{"/proc"},
		SyntheticFiles: []string{"/sfile"},
		HostDirs:       map[string]bool{"/u": true},
		SystemLinks:    map[string]string{"/sl": "/target"},
	}, covDaemon(t))

	proc, _ := covLookup(t, root, "/proc")
	if _, _, errno := proc.Open(context.Background(), uint32(os.O_RDONLY)); errno != syscall.EISDIR {
		t.Fatalf("open of a synthetic directory = %v, want EISDIR", errno)
	}
	union, _ := covLookup(t, root, "/u")
	if _, _, errno := union.Open(context.Background(), uint32(os.O_RDONLY)); errno != syscall.EISDIR {
		t.Fatalf("open of a union directory = %v, want EISDIR", errno)
	}
	link, _ := covLookup(t, root, "/sl")
	if _, _, errno := link.Open(context.Background(), uint32(os.O_RDONLY)); errno != syscall.ELOOP {
		t.Fatalf("open of a structural link = %v, want ELOOP", errno)
	}
	placeholder, _ := covLookup(t, root, "/sfile")
	if _, _, errno := placeholder.Open(context.Background(), uint32(os.O_WRONLY)); errno != syscall.EROFS {
		t.Fatalf("write open of a synthetic file = %v, want EROFS", errno)
	}
	h, _, errno := placeholder.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatalf("read open of a synthetic file: %v", errno)
	}
	if got := readHandle(t, placeholder, h); len(got) != 0 {
		t.Fatalf("synthetic file served %q", got)
	}
	h.(*handle).Release(context.Background())
}

// A write open of a read-only host tree is EROFS, and a host node whose
// backing vanished is ENOENT.
func TestOpenHostReadOnlyAndMissingBacking__ReturnEROFSAndENOENT(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("body"), 0o600)
	readOnly := covRoot(t, &Layout{Local: readOnlyTree{prefix: dir}}, covDaemon(t))
	node, _ := covLookup(t, readOnly, file)
	if _, _, errno := node.Open(context.Background(), uint32(os.O_WRONLY)); errno != syscall.EROFS {
		t.Fatalf("write open in a read-only tree = %v, want EROFS", errno)
	}

	writable := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	parent, _ := covLookup(t, writable, dir)
	inode, f, _, errno := parent.Create(context.Background(), "gone", uint32(os.O_WRONLY|os.O_CREATE), 0o600, &fuse.EntryOut{})
	if errno != 0 {
		t.Fatal(errno)
	}
	f.(*handle).Release(context.Background())
	if err := os.Remove(filepath.Join(dir, "gone")); err != nil {
		t.Fatal(err)
	}
	if _, _, errno := inode.Operations().(*Node).Open(context.Background(), uint32(os.O_RDONLY)); errno != syscall.ENOENT {
		t.Fatalf("open of a host node with no backing = %v, want ENOENT", errno)
	}
}

// O_TRUNC reaches the daemon as a descriptor truncation after the identity
// check, and its failure is reported with the daemon's errno.
func TestOpenRemoteTruncate__ClearsDaemonFileAndMapsFailure(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/file", []byte("0123456789"), 0o600)
	node, _ := covLookup(t, root, "/proj/file")
	h, fuseFlags, errno := node.Open(context.Background(), uint32(os.O_RDWR|os.O_TRUNC))
	if errno != 0 {
		t.Fatalf("open with O_TRUNC: %v", errno)
	}
	if fuseFlags&fuse.FOPEN_DIRECT_IO == 0 {
		t.Fatalf("remote open offered a page cache")
	}
	h.(*handle).Release(context.Background())
	if _, size, _ := covHostMode(t, remote.host("/proj/file")); size != 0 {
		t.Fatalf("daemon size after O_TRUNC = %d, want 0", size)
	}

	failing := &covHookRemote{mappedRemote: remote}
	failing.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
		if req.Op == proto.FxFtruncate {
			return covErr(syscall.EACCES), nil, true
		}
		return nil, nil, false
	}
	daemonFile(t, remote, "/proj/held", []byte("keep"), 0o600)
	heldNode, _ := covLookup(t, covRoot(t, &Layout{}, failing), "/proj/held")
	if _, _, errno := heldNode.Open(context.Background(), uint32(os.O_RDWR|os.O_TRUNC)); errno != syscall.EACCES {
		t.Fatalf("open whose truncate failed = %v, want EACCES", errno)
	}
	if got, err := os.ReadFile(remote.host("/proj/held")); err != nil || string(got) != "keep" {
		t.Fatalf("failed truncate changed bytes: %q, %v", got, err)
	}
}

// An append-only remote handle sends the write with the daemon's append
// position, so bytes land at the end of the live file.
func TestWriteRemoteAppendHandle__AppendsAtDaemonEnd(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/log", []byte("one;"), 0o600)
	node, _ := covLookup(t, root, "/proj/log")
	h, _, errno := node.Open(context.Background(), uint32(os.O_WRONLY|os.O_APPEND))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer h.(*handle).Release(context.Background())
	if _, errno := node.Write(context.Background(), h, []byte("two;"), 0); errno != 0 {
		t.Fatalf("append write: %v", errno)
	}
	if got, err := os.ReadFile(remote.host("/proj/log")); err != nil || string(got) != "one;two;" {
		t.Fatalf("appended bytes = %q, %v", got, err)
	}
}

// A write larger than one reply is chunked and every chunk keeps its offset.
func TestWriteRemoteLargePayload__ChunksWithoutLosingBytes(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/big", nil, 0o600)
	node, _ := covLookup(t, root, "/proj/big")
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer h.(*handle).Release(context.Background())
	data := make([]byte, proto.MaxIO+17)
	for i := range data {
		data[i] = byte(i ^ i>>9)
	}
	count, errno := node.Write(context.Background(), h, data, 0)
	if errno != 0 || int(count) != len(data) {
		t.Fatalf("large write = %d, %v", count, errno)
	}
	got, err := os.ReadFile(remote.host("/proj/big"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(data) {
		t.Fatalf("daemon size = %d, want %d", len(got), len(data))
	}
	for i := range data {
		if got[i] != data[i] {
			t.Fatalf("byte %d = %#x, want %#x", i, got[i], data[i])
		}
	}
}

// A remote open reports the transport or daemon failure that stopped it.
func TestOpenRemoteFailures__ReturnConcreteErrno(t *testing.T) {
	remote := covDaemon(t)
	daemonFile(t, remote, "/proj/file", []byte("x"), 0o600)
	cases := []struct {
		name string
		hook func(*proto.FxReq, int) (*proto.FxResp, error, bool)
		want syscall.Errno
	}{
		{"nil reply", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, nil, true }, syscall.EIO},
		{"wrong kind", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return &proto.FxResp{Kind: proto.KOk}, nil, true }, syscall.EIO},
		{"daemon errno", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return covErr(syscall.EACCES), nil, true }, syscall.EACCES},
		{"transport", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, syscall.EIO, true }, syscall.EIO},
	}
	for _, c := range cases {
		hook := &covHookRemote{mappedRemote: remote}
		hook.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
			if req.Op == proto.FxOpen {
				return c.hook(req, nth)
			}
			return nil, nil, false
		}
		root := covRoot(t, &Layout{}, hook)
		node, _ := covLookup(t, root, "/proj/file")
		if _, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY)); errno != c.want {
			t.Fatalf("%s: open = %v, want %v", c.name, errno, c.want)
		}
	}

	// A filesystem with no daemon at all cannot open remote content.
	bare := &Node{lay: &Layout{}, src: backing{kind: sourceRemote}}
	if _, _, errno := bare.Open(context.Background(), uint32(os.O_RDONLY)); errno != syscall.EIO {
		t.Fatalf("open without a remote = %v, want EIO", errno)
	}
}

// Read answers from the descriptor it was given and reports the failure of a
// descriptor or reply it cannot use.
func TestReadHandlePaths__ServeBytesAndReportErrors(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("host-bytes"), 0o600)
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	node, _ := covLookup(t, root, file)
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatal(errno)
	}
	hnd := h.(*handle)
	defer hnd.Release(context.Background())
	buf := make([]byte, 16)
	result, errno := node.Read(context.Background(), hnd, buf, 0)
	if errno != 0 {
		t.Fatalf("host read: %v", errno)
	}
	if data, status := result.Bytes(buf); status != fuse.OK || string(data) != "host-bytes" {
		t.Fatalf("host read = %q, status %v", data, status)
	}

	if _, errno := node.Read(context.Background(), nil, buf, 0); errno != syscall.EBADF {
		t.Fatalf("read without a handle = %v, want EBADF", errno)
	}
	if _, errno := (&Node{}).Read(context.Background(), &handle{}, buf, 0); errno != syscall.EBADF {
		t.Fatalf("read from a handle without a descriptor = %v, want EBADF", errno)
	}

	closed, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	if _, errno := node.Read(context.Background(), &handle{fd: closed}, buf, 0); errno == 0 {
		t.Fatal("read from a closed descriptor reported success")
	}

	remote := covDaemon(t)
	daemonFile(t, remote, "/proj/file", []byte("daemon-bytes"), 0o600)
	remoteNode, _ := covLookup(t, covRoot(t, &Layout{}, remote), "/proj/file")
	rh, _, errno := remoteNode.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer rh.(*handle).Release(context.Background())
	result, errno = remoteNode.Read(context.Background(), rh, buf, 0)
	if errno != 0 {
		t.Fatalf("remote read: %v", errno)
	}
	if data, status := result.Bytes(buf); status != fuse.OK || string(data) != "daemon-bytes" {
		t.Fatalf("remote read = %q, status %v", data, status)
	}

	cases := []struct {
		name string
		hook func(*proto.FxReq, int) (*proto.FxResp, error, bool)
		want syscall.Errno
	}{
		{"nil reply", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, nil, true }, syscall.EIO},
		{"oversized reply", func(req *proto.FxReq, _ int) (*proto.FxResp, error, bool) {
			return &proto.FxResp{Kind: proto.KData, Data: make([]byte, int(req.Size)+1)}, nil, true
		}, syscall.EIO},
		{"daemon errno", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return covErr(syscall.EACCES), nil, true }, syscall.EACCES},
		{"transport", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, syscall.EIO, true }, syscall.EIO},
	}
	for _, c := range cases {
		hook := &covHookRemote{mappedRemote: covDaemon(t)}
		hook.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
			if req.Op == proto.FxPread {
				return c.hook(req, nth)
			}
			return nil, nil, false
		}
		daemonFile(t, hook.mappedRemote, "/proj/file", []byte("x"), 0o600)
		n, _ := covLookup(t, covRoot(t, &Layout{}, hook), "/proj/file")
		hh, _, errno := n.Open(context.Background(), uint32(os.O_RDONLY))
		if errno != 0 {
			t.Fatal(errno)
		}
		if _, errno := n.Read(context.Background(), hh, buf, 0); errno != c.want {
			t.Fatalf("%s: read = %v, want %v", c.name, errno, c.want)
		}
		hh.(*handle).Release(context.Background())
	}
}

// Write refuses read-only and phantom handles, reports descriptor failures and
// maps every daemon failure.
func TestWriteFailurePaths__ReturnConcreteErrno(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("body"), 0o600)
	readOnly := covRoot(t, &Layout{Local: readOnlyTree{prefix: dir}}, covDaemon(t))
	node, _ := covLookup(t, readOnly, file)
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer h.(*handle).Release(context.Background())
	if _, errno := node.Write(context.Background(), h, []byte("x"), 0); errno != syscall.EROFS {
		t.Fatalf("write through a read-only handle = %v, want EROFS", errno)
	}
	if _, errno := node.Write(context.Background(), nil, []byte("x"), 0); errno != syscall.EBADF {
		t.Fatalf("write without a handle = %v, want EBADF", errno)
	}
	if _, errno := (&Node{}).Write(context.Background(), &handle{}, []byte("x"), 0); errno != syscall.EIO {
		t.Fatalf("write to a handle with no descriptor = %v, want EIO", errno)
	}

	roFile, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer roFile.Close()
	if _, errno := (&Node{}).Write(context.Background(), &handle{fd: roFile}, []byte("x"), 0); errno != syscall.EBADF {
		t.Fatalf("write to a read-only descriptor = %v, want EBADF", errno)
	}

	// A daemon failure is reported with its errno, and never as a count.
	remote := covDaemon(t)
	cases := []struct {
		name string
		hook func(*proto.FxReq, int) (*proto.FxResp, error, bool)
		want syscall.Errno
	}{
		{"daemon errno", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return covErr(syscall.EACCES), nil, true }, syscall.EACCES},
		{"transport", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, syscall.EIO, true }, syscall.EIO},
		{"zero count", func(*proto.FxReq, int) (*proto.FxResp, error, bool) {
			return &proto.FxResp{Kind: proto.KOk, Count: 0}, nil, true
		}, syscall.EIO},
	}
	for _, c := range cases {
		hook := &covHookRemote{mappedRemote: remote}
		hook.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
			if req.Op == proto.FxPwrite {
				return c.hook(req, nth)
			}
			return nil, nil, false
		}
		daemonFile(t, remote, "/proj/file", []byte("x"), 0o600)
		n, _ := covLookup(t, covRoot(t, &Layout{}, hook), "/proj/file")
		hh, _, errno := n.Open(context.Background(), uint32(os.O_RDWR))
		if errno != 0 {
			t.Fatal(errno)
		}
		if count, errno := n.Write(context.Background(), hh, []byte("0123456789"), 0); errno != c.want || count != 0 {
			t.Fatalf("%s: write = %d, %v, want 0/%v", c.name, count, errno, c.want)
		}
		hh.(*handle).Release(context.Background())
	}
}

// A remote Getlk answer is copied into the reply with the wire's end-of-file
// normalized, and every failure is reported.
func TestGetlkRemote__ReportsConflictsAndFailures(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/lock", []byte("0123456789"), 0o600)
	node, _ := covLookup(t, root, "/proj/lock")
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer h.(*handle).Release(context.Background())
	lk := fuse.FileLock{Typ: syscall.F_WRLCK, Start: 0, End: 9}
	var out fuse.FileLock
	if errno := node.Getlk(context.Background(), h, 1, &lk, 0, &out); errno != 0 || out.Typ != syscall.F_UNLCK {
		t.Fatalf("unconflicted getlk = typ %d, %v", out.Typ, errno)
	}

	cases := []struct {
		name string
		hook func(*proto.FxReq, int) (*proto.FxResp, error, bool)
		want syscall.Errno
	}{
		{"conflict", func(*proto.FxReq, int) (*proto.FxResp, error, bool) {
			return &proto.FxResp{Kind: proto.KOk, Lock: &proto.LockInfo{Typ: 1, Start: 0, End: ^uint64(0)}}, nil, true
		}, 0},
		{"nil reply", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, nil, true }, syscall.EIO},
		{"daemon errno", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return covErr(syscall.EACCES), nil, true }, syscall.EACCES},
		{"transport", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, syscall.EIO, true }, syscall.EIO},
	}
	for _, c := range cases {
		hook := &covHookRemote{mappedRemote: remote}
		hook.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
			if req.Op == proto.FxGetlk {
				return c.hook(req, nth)
			}
			return nil, nil, false
		}
		n, _ := covLookup(t, covRoot(t, &Layout{}, hook), "/proj/lock")
		hh, _, errno := n.Open(context.Background(), uint32(os.O_RDWR))
		if errno != 0 {
			t.Fatal(errno)
		}
		out := fuse.FileLock{}
		errno = n.Getlk(context.Background(), hh, 1, &lk, 0, &out)
		if errno != c.want {
			t.Fatalf("%s: getlk = %v, want %v", c.name, errno, c.want)
		}
		if c.name == "conflict" {
			if out.Typ != syscall.F_WRLCK || out.Start != 0 || out.End != math.MaxInt64 {
				t.Fatalf("conflict reply = %+v, want a whole-file write lock clamped to OFFSET_MAX", out)
			}
		}
		hh.(*handle).Release(context.Background())
	}
}

// A local Getlk answers for the descriptor and reports malformed ranges and
// descriptor failures.
func TestGetlkLocal__ReportsUnlockedRangeAndErrors(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "lock", []byte("0123456789"), 0o600)
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	node, _ := covLookup(t, root, file)
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatal(errno)
	}
	hnd := h.(*handle)
	defer hnd.Release(context.Background())
	lk := fuse.FileLock{Typ: syscall.F_WRLCK, Start: 0, End: 9}
	var out fuse.FileLock
	if errno := node.Getlk(context.Background(), hnd, 1, &lk, 0, &out); errno != 0 || out.Typ != syscall.F_UNLCK {
		t.Fatalf("local getlk = typ %d, %v", out.Typ, errno)
	}
	bad := fuse.FileLock{Typ: syscall.F_WRLCK, Start: 10, End: 5}
	if errno := node.Getlk(context.Background(), hnd, 1, &bad, 0, &out); errno != syscall.EINVAL {
		t.Fatalf("local getlk with end before start = %v, want EINVAL", errno)
	}
	if errno := node.Getlk(context.Background(), nil, 1, &lk, 0, &out); errno != syscall.EBADF {
		t.Fatalf("local getlk without a handle = %v, want EBADF", errno)
	}
	if errno := node.Getlk(context.Background(), hnd, 1, &fuse.FileLock{Typ: syscall.F_WRLCK, Start: ^uint64(0), End: ^uint64(0)}, 0, &out); errno != syscall.EINVAL {
		t.Fatalf("local getlk with an inexpressible start = %v, want EINVAL", errno)
	}
}

// Setlk routes a flock request to flock(2), where separate descriptions
// conflict, and reports the refusals.
func TestSetlkLocalFlock__SeparatesDescriptionsAndReleasesOnUnlock(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "lock", []byte("0123456789"), 0o600)
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	node, _ := covLookup(t, root, file)
	h1, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer h1.(*handle).Release(context.Background())
	h2, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer h2.(*handle).Release(context.Background())

	exclusive := fuse.FileLock{Typ: syscall.F_WRLCK}
	if errno := node.Setlk(context.Background(), h1, 1, &exclusive, fuse.LK_FLOCK); errno != 0 {
		t.Fatalf("flock exclusive: %v", errno)
	}
	if errno := node.Setlk(context.Background(), h2, 2, &exclusive, fuse.LK_FLOCK); errno != syscall.EAGAIN && errno != syscall.EWOULDBLOCK {
		t.Fatalf("conflicting flock = %v, want EWOULDBLOCK", errno)
	}
	unlock := fuse.FileLock{Typ: syscall.F_UNLCK}
	if errno := node.Setlk(context.Background(), h1, 1, &unlock, fuse.LK_FLOCK); errno != 0 {
		t.Fatalf("flock unlock: %v", errno)
	}
	if errno := node.Setlk(context.Background(), h2, 2, &exclusive, fuse.LK_FLOCK); errno != 0 {
		t.Fatalf("flock after unlock: %v", errno)
	}
	invalid := fuse.FileLock{Typ: 42}
	if errno := node.Setlk(context.Background(), h2, 2, &invalid, fuse.LK_FLOCK); errno != syscall.EINVAL {
		t.Fatalf("flock with an unknown type = %v, want EINVAL", errno)
	}
}

// Setlk without the flock flag goes through POSIX fcntl: a malformed range is
// EINVAL, a closed descriptor carries the kernel's errno, and a missing handle
// is EBADF.
func TestSetlkLocalFcntl__ReportsRangeAndDescriptorErrors(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "lock", []byte("0123456789"), 0o600)
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	node, _ := covLookup(t, root, file)
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatal(errno)
	}
	hnd := h.(*handle)
	defer hnd.Release(context.Background())
	write := fuse.FileLock{Typ: syscall.F_WRLCK, Start: 0, End: 9}
	if errno := node.Setlk(context.Background(), hnd, 1, &write, 0); errno != 0 {
		t.Fatalf("setlk write: %v", errno)
	}
	bad := fuse.FileLock{Typ: syscall.F_WRLCK, Start: 10, End: 5}
	if errno := node.Setlk(context.Background(), hnd, 1, &bad, 0); errno != syscall.EINVAL {
		t.Fatalf("setlk with end before start = %v, want EINVAL", errno)
	}
	if errno := node.Setlk(context.Background(), nil, 1, &write, 0); errno != syscall.EBADF {
		t.Fatalf("setlk without a handle = %v, want EBADF", errno)
	}
	closed, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	if errno := node.Setlk(context.Background(), &handle{fd: closed}, 1, &write, 0); errno == 0 {
		t.Fatal("setlk on a closed descriptor reported success")
	}
}

// A remote Setlk answer is the daemon's, including a conflict and transport
// failures.
func TestSetlkRemote__ReportsDaemonAnswerAndTransportFailure(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/lock", []byte("0123456789"), 0o600)
	node, _ := covLookup(t, root, "/proj/lock")
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer h.(*handle).Release(context.Background())
	lk := fuse.FileLock{Typ: syscall.F_WRLCK, Start: 0, End: 9}
	if errno := node.Setlk(context.Background(), h, 1, &lk, 0); errno != 0 {
		t.Fatalf("remote setlk: %v", errno)
	}
	cases := []struct {
		name string
		hook func(*proto.FxReq, int) (*proto.FxResp, error, bool)
		want syscall.Errno
	}{
		{"conflict", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return covErr(syscall.EAGAIN), nil, true }, syscall.EAGAIN},
		{"transport", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, syscall.EIO, true }, syscall.EIO},
		{"nil reply", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, nil, true }, syscall.EIO},
	}
	for _, c := range cases {
		hook := &covHookRemote{mappedRemote: remote}
		hook.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
			if req.Op == proto.FxSetlk || req.Op == proto.FxSetlkw {
				return c.hook(req, nth)
			}
			return nil, nil, false
		}
		n, _ := covLookup(t, covRoot(t, &Layout{}, hook), "/proj/lock")
		hh, _, errno := n.Open(context.Background(), uint32(os.O_RDWR))
		if errno != 0 {
			t.Fatal(errno)
		}
		if errno := n.Setlk(context.Background(), hh, 1, &lk, 0); errno != c.want {
			t.Fatalf("%s: setlk = %v, want %v", c.name, errno, c.want)
		}
		hh.(*handle).Release(context.Background())
	}
}

// Fsync reports durability for each kind of handle and refuses one with no
// descriptor at all.
func TestFsyncHandlePaths__ReportDurabilityAndErrors(t *testing.T) {
	if errno := (&Node{}).Fsync(context.Background(), nil, 0); errno != 0 {
		t.Fatalf("node fsync without a handle = %v, want success", errno)
	}
	if errno := (&Node{}).Fsync(context.Background(), &handle{phantom: true}, 0); errno != 0 {
		t.Fatalf("phantom fsync = %v, want success", errno)
	}
	if errno := (&Node{}).Fsync(context.Background(), &handle{}, 0); errno != syscall.EBADF {
		t.Fatalf("fsync without a descriptor = %v, want EBADF", errno)
	}

	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("body"), 0o600)
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	node, _ := covLookup(t, root, file)
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatal(errno)
	}
	if errno := node.Fsync(context.Background(), h, 0); errno != 0 {
		t.Fatalf("host fsync: %v", errno)
	}
	h.(*handle).Release(context.Background())

	remote := covDaemon(t)
	daemonFile(t, remote, "/proj/file", []byte("body"), 0o600)
	remoteNode, _ := covLookup(t, covRoot(t, &Layout{}, remote), "/proj/file")
	rh, _, errno := remoteNode.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatal(errno)
	}
	if errno := remoteNode.Fsync(context.Background(), rh, 0); errno != 0 {
		t.Fatalf("remote fsync: %v", errno)
	}
	rh.(*handle).Release(context.Background())

	for _, c := range []struct {
		name string
		hook func(*proto.FxReq, int) (*proto.FxResp, error, bool)
		want syscall.Errno
	}{
		{"daemon errno", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return covErr(syscall.EACCES), nil, true }, syscall.EACCES},
		{"transport", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, syscall.EIO, true }, syscall.EIO},
	} {
		hook := &covHookRemote{mappedRemote: remote}
		hook.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
			if req.Op == proto.FxFsync {
				return c.hook(req, nth)
			}
			return nil, nil, false
		}
		n, _ := covLookup(t, covRoot(t, &Layout{}, hook), "/proj/file")
		hh, _, errno := n.Open(context.Background(), uint32(os.O_RDWR))
		if errno != 0 {
			t.Fatal(errno)
		}
		if errno := n.Fsync(context.Background(), hh, 0); errno != c.want {
			t.Fatalf("%s: fsync = %v, want %v", c.name, errno, c.want)
		}
		hh.(*handle).Release(context.Background())
	}
}

// Flush is the close-time durability request: a writable handle syncs and a
// failed sync is reported.
func TestFlushWritableHandle__SyncsAndReportsFailure(t *testing.T) {
	remote := covDaemon(t)
	daemonFile(t, remote, "/proj/file", []byte("body"), 0o600)
	root := covRoot(t, &Layout{}, remote)
	node, _ := covLookup(t, root, "/proj/file")
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatal(errno)
	}
	defer h.(*handle).Release(context.Background())
	if errno := h.(*handle).Flush(context.Background()); errno != 0 {
		t.Fatalf("flush writable handle: %v", errno)
	}

	failing := &covHookRemote{mappedRemote: remote}
	failing.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
		if req.Op == proto.FxFsync {
			return covErr(syscall.EACCES), nil, true
		}
		return nil, nil, false
	}
	n, _ := covLookup(t, covRoot(t, &Layout{}, failing), "/proj/file")
	hh, _, errno := n.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatal(errno)
	}
	if errno := hh.(*handle).Flush(context.Background()); errno != syscall.EACCES {
		t.Fatalf("flush with a failed sync = %v, want EACCES", errno)
	}
}

// Release closes exactly the descriptor it holds, once.
func TestRelease__ClosesDescriptorOnceAndReportsFailure(t *testing.T) {
	remote := covDaemon(t)
	daemonFile(t, remote, "/proj/file", []byte("body"), 0o600)
	root := covRoot(t, &Layout{}, remote)
	node, _ := covLookup(t, root, "/proj/file")
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatal(errno)
	}
	before := covDaemonCalls(remote)
	hnd := h.(*handle)
	if errno := hnd.Release(context.Background()); errno != 0 {
		t.Fatalf("release: %v", errno)
	}
	if after := covDaemonCalls(remote); after != before+1 {
		t.Fatalf("release sent %d requests, want 1", after-before)
	}
	if errno := hnd.Release(context.Background()); errno != 0 {
		t.Fatalf("second release: %v", errno)
	}
	if after := covDaemonCalls(remote); after != before+1 {
		t.Fatal("second release closed the daemon handle again")
	}

	failing := &covHookRemote{mappedRemote: remote}
	failing.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
		if req.Op == proto.FxClose {
			return nil, syscall.EIO, true
		}
		return nil, nil, false
	}
	n, _ := covLookup(t, covRoot(t, &Layout{}, failing), "/proj/file")
	hh, _, errno := n.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatal(errno)
	}
	if errno := hh.(*handle).Release(context.Background()); errno != syscall.EIO {
		t.Fatalf("release with a failing daemon close = %v, want EIO", errno)
	}

	dir := t.TempDir()
	hostFile := covWriteHost(t, dir, "file", []byte("body"), 0o600)
	hostNode, _ := covLookup(t, covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t)), hostFile)
	fh, _, errno := hostNode.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatal(errno)
	}
	hostHandle := fh.(*handle)
	if errno := hostHandle.Release(context.Background()); errno != 0 || hostHandle.fd != nil {
		t.Fatalf("host release = %v, fd=%v", errno, hostHandle.fd)
	}
	if errno := hostHandle.Release(context.Background()); errno != 0 {
		t.Fatalf("second host release = %v", errno)
	}
}

// covDaemonCalls counts the requests a mapped daemon answered.
func covDaemonCalls(r *mappedRemote) int {
	return len(r.calls)
}

// Getattr answers from the retained answer, the host inode, a structural
// directory or the placeholder, and reports a daemon failure.
func TestGetattrNodePaths__ReportAttributesAndErrors(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{HostDirs: map[string]bool{"/u": true}, SyntheticFiles: []string{"/sfile"}}, remote)
	daemonFile(t, remote, "/proj/file", []byte("daemon-body"), 0o640)
	node, entry := covLookup(t, root, "/proj/file")
	before := covDaemonCalls(remote)
	var out fuse.AttrOut
	if errno := node.Getattr(context.Background(), nil, &out); errno != 0 {
		t.Fatalf("remote getattr: %v", errno)
	}
	if covDaemonCalls(remote) != before {
		t.Fatal("a retained remote answer was not reused")
	}
	if out.Ino != entry.Ino || out.Size != entry.Size || out.Mode != entry.Mode {
		t.Fatalf("getattr attrs = %+v, want %+v", out.Attr, entry.Attr)
	}

	union, _ := covLookup(t, root, "/u")
	if errno := union.Getattr(context.Background(), nil, &out); errno != 0 {
		t.Fatalf("union getattr: %v", errno)
	}
	if out.Mode != proto.SIFDIR|0o555 || out.Ino == 0 {
		t.Fatalf("union attrs = %+v", out.Attr)
	}

	placeholder, _ := covLookup(t, root, "/sfile")
	if errno := placeholder.Getattr(context.Background(), nil, &out); errno != 0 {
		t.Fatalf("synthetic getattr: %v", errno)
	}
	if out.Mode != proto.SIFREG|0o600 {
		t.Fatalf("synthetic attrs = %+v", out.Attr)
	}

	dir := t.TempDir()
	hostFile := covWriteHost(t, dir, "file", []byte("host"), 0o600)
	hostNode, hostEntry := covLookup(t, covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t)), hostFile)
	if errno := hostNode.Getattr(context.Background(), nil, &out); errno != 0 {
		t.Fatalf("host getattr: %v", errno)
	}
	if out.Ino != hostEntry.Ino || out.Size != hostEntry.Size {
		t.Fatalf("host getattr attrs = %+v, want %+v", out.Attr, hostEntry.Attr)
	}

	// A daemon failure after the window is the daemon's errno.
	failing := &covHookRemote{mappedRemote: remote}
	failing.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
		// The lookup stat'ed /proj (1) and /proj/file (2); the stat under test
		// is the request after them.
		if req.Op == proto.FxStat && nth == 3 {
			return covErr(syscall.EACCES), nil, true
		}
		return nil, nil, false
	}
	failNode, _ := covLookup(t, covRoot(t, &Layout{}, failing), "/proj/file")
	failNode.state.forgetResolve(failNode.currentPath())
	if errno := failNode.Getattr(context.Background(), nil, &out); errno != syscall.EACCES {
		t.Fatalf("getattr with a failing daemon stat = %v, want EACCES", errno)
	}
}

// A node whose host backing disappeared reports ENOENT from Getattr.
func TestGetattrHostMissingBacking__ReturnsENOENT(t *testing.T) {
	dir := t.TempDir()
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	parent, _ := covLookup(t, root, dir)
	inode, f, _, errno := parent.Create(context.Background(), "gone", uint32(os.O_WRONLY|os.O_CREATE), 0o600, &fuse.EntryOut{})
	if errno != 0 {
		t.Fatal(errno)
	}
	f.(*handle).Release(context.Background())
	if err := os.Remove(filepath.Join(dir, "gone")); err != nil {
		t.Fatal(err)
	}
	var out fuse.AttrOut
	if errno := inode.Operations().(*Node).Getattr(context.Background(), nil, &out); errno != syscall.ENOENT {
		t.Fatalf("getattr of a missing host backing = %v, want ENOENT", errno)
	}
}

// A handle answers its own stat: a placeholder from its base attributes, a
// host descriptor from fstat, a daemon descriptor from FxFstat.
func TestGetattrHandlePaths__DescribeEachDescriptor(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("host"), 0o600)
	root := covRoot(t, &Layout{Local: fixedLocal(dir), SyntheticFiles: []string{"/sfile"}}, covDaemon(t))
	node, _ := covLookup(t, root, file)
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatal(errno)
	}
	var out fuse.AttrOut
	if errno := node.Getattr(context.Background(), h, &out); errno != 0 {
		t.Fatalf("host handle getattr: %v", errno)
	}
	if out.Size != 4 || out.Ino == 0 {
		t.Fatalf("host handle attrs = %+v", out.Attr)
	}
	h.(*handle).Release(context.Background())

	placeholder, _ := covLookup(t, root, "/sfile")
	ph, _, errno := placeholder.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatal(errno)
	}
	if errno := placeholder.Getattr(context.Background(), ph, &out); errno != 0 {
		t.Fatalf("placeholder handle getattr: %v", errno)
	}
	if out.Mode != proto.SIFREG|0o600 || out.Ino == 0 {
		t.Fatalf("placeholder handle attrs = %+v", out.Attr)
	}
	ph.(*handle).Release(context.Background())

	remote := covDaemon(t)
	daemonFile(t, remote, "/proj/file", []byte("daemon"), 0o600)
	remoteNode, _ := covLookup(t, covRoot(t, &Layout{}, remote), "/proj/file")
	rh, _, errno := remoteNode.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatal(errno)
	}
	if errno := remoteNode.Getattr(context.Background(), rh, &out); errno != 0 {
		t.Fatalf("remote handle getattr: %v", errno)
	}
	if out.Size != 6 {
		t.Fatalf("remote handle attrs = %+v", out.Attr)
	}
	rh.(*handle).Release(context.Background())

	closed, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	if errno := node.Getattr(context.Background(), &handle{fd: closed, path: file}, &out); errno == 0 {
		t.Fatal("getattr from a closed descriptor reported success")
	}
	if errno := (&Node{}).Getattr(context.Background(), &handle{}, &out); errno != syscall.EBADF {
		t.Fatalf("getattr from a handle with no descriptor = %v, want EBADF", errno)
	}

	cases := []struct {
		name string
		hook func(*proto.FxReq, int) (*proto.FxResp, error, bool)
		want syscall.Errno
	}{
		{"nil reply", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, nil, true }, syscall.EIO},
		{"wrong kind", func(*proto.FxReq, int) (*proto.FxResp, error, bool) {
			return &proto.FxResp{Kind: proto.KDir}, nil, true
		}, syscall.EIO},
		{"daemon errno", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return covErr(syscall.EACCES), nil, true }, syscall.EACCES},
		{"transport", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, syscall.EIO, true }, syscall.EIO},
	}
	for _, c := range cases {
		hook := &covHookRemote{mappedRemote: remote}
		hook.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
			if req.Op == proto.FxFstat {
				return c.hook(req, nth)
			}
			return nil, nil, false
		}
		n, _ := covLookup(t, covRoot(t, &Layout{}, hook), "/proj/file")
		hh, _, errno := n.Open(context.Background(), uint32(os.O_RDONLY))
		if errno != 0 {
			t.Fatal(errno)
		}
		if errno := n.Getattr(context.Background(), hh, &out); errno != c.want {
			t.Fatalf("%s: handle getattr = %v, want %v", c.name, errno, c.want)
		}
		hh.(*handle).Release(context.Background())
	}
}

// A directory listing reuses the retained enumeration inside the window, and a
// failing daemon listing releases the descriptor it opened.
func TestReaddirRemote__ReusesRetainedListingAndReleasesFailedHandle(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/c", []byte("c"), 0o600)
	daemonFile(t, remote, "/proj/a", []byte("a"), 0o600)
	daemonFile(t, remote, "/proj/b", []byte("b"), 0o600)
	parent, _ := covLookup(t, root, "/proj")
	first := listedSequence(t, parent)
	if len(first) != 3 || first[0] != "a" || first[2] != "c" {
		t.Fatalf("remote listing = %v, want [a b c]", first)
	}
	before := opCalls(remote, proto.FxList)
	second := listedSequence(t, parent)
	if len(second) != 3 || second[1] != "b" {
		t.Fatalf("second remote listing = %v", second)
	}
	if got := opCalls(remote, proto.FxList) - before; got != 0 {
		t.Fatalf("second listing inside the window sent %d daemon listings", got)
	}

	failing := &covHookRemote{mappedRemote: remote}
	failing.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
		if req.Op == proto.FxList {
			return covErr(syscall.EACCES), nil, true
		}
		return nil, nil, false
	}
	n, _ := covLookup(t, covRoot(t, &Layout{}, failing), "/proj")
	closes := failing.callsOf(proto.FxClose)
	if _, errno := n.Readdir(context.Background()); errno != syscall.EACCES {
		t.Fatalf("readdir with a failing daemon listing = %v, want EACCES", errno)
	}
	if got := failing.callsOf(proto.FxClose) - closes; got != 1 {
		t.Fatalf("failed readdir sent %d closes, want 1", got)
	}
}

// The remote listing failures that are not an errno become EIO or the mapped
// errno, never an empty success.
func TestReaddirRemoteBadReplies__ReturnConcreteErrno(t *testing.T) {
	remote := covDaemon(t)
	daemonFile(t, remote, "/proj/a", []byte("a"), 0o600)
	cases := []struct {
		name string
		hook func(*proto.FxReq, int) (*proto.FxResp, error, bool)
		want syscall.Errno
	}{
		{"nil reply", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, nil, true }, syscall.EIO},
		{"wrong kind", func(*proto.FxReq, int) (*proto.FxResp, error, bool) {
			return &proto.FxResp{Kind: proto.KStat}, nil, true
		}, syscall.EIO},
		{"transport", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, syscall.EIO, true }, syscall.EIO},
	}
	for _, c := range cases {
		hook := &covHookRemote{mappedRemote: remote}
		hook.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
			if req.Op == proto.FxList {
				return c.hook(req, nth)
			}
			return nil, nil, false
		}
		n, _ := covLookup(t, covRoot(t, &Layout{}, hook), "/proj")
		if _, errno := n.Readdir(context.Background()); errno != c.want {
			t.Fatalf("%s: readdir = %v, want %v", c.name, errno, c.want)
		}
	}
}

// Seekdir repositions the descriptor's listing cursor and refuses an offset
// past its end.
func TestSeekdirAndReaddirent__WalkTheLoadedListing(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	daemonFile(t, remote, "/proj/a", []byte("a"), 0o600)
	daemonFile(t, remote, "/proj/b", []byte("b"), 0o600)
	parent, _ := covLookup(t, root, "/proj")
	f, _, errno := parent.OpendirHandle(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatal(errno)
	}
	h := f.(*handle)
	defer h.Release(context.Background())
	if errno := h.loadEntries(); errno != 0 {
		t.Fatal(errno)
	}
	if errno := h.Seekdir(context.Background(), 1); errno != 0 {
		t.Fatalf("seekdir(1): %v", errno)
	}
	entry, errno := h.Readdirent(context.Background())
	if errno != 0 || entry == nil || entry.Name != "b" {
		t.Fatalf("readdirent after seek(1) = %+v, %v", entry, errno)
	}
	if errno := h.Seekdir(context.Background(), uint64(len(h.ents))); errno != 0 {
		t.Fatalf("seekdir(end): %v", errno)
	}
	if entry, errno := h.Readdirent(context.Background()); errno != 0 || entry != nil {
		t.Fatalf("readdirent at end = %+v, %v", entry, errno)
	}
	if errno := h.Seekdir(context.Background(), uint64(len(h.ents))+1); errno != syscall.EINVAL {
		t.Fatalf("seekdir past the end = %v, want EINVAL", errno)
	}
}

// A handle whose fd is not a directory cannot load entries, and every consumer
// of that listing reports its errno.
func TestLoadEntriesFromNonDirectory__ReturnsENOTDIR(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("x"), 0o600)
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := &handle{fd: f}
	if errno := h.loadEntries(); errno != syscall.ENOTDIR {
		t.Fatalf("loadEntries on a regular file = %v, want ENOTDIR", errno)
	}
	if entry, errno := h.Readdirent(context.Background()); errno != syscall.ENOTDIR || entry != nil {
		t.Fatalf("readdirent = %+v, %v, want ENOTDIR", entry, errno)
	}
	if errno := h.Seekdir(context.Background(), 0); errno != syscall.ENOTDIR {
		t.Fatalf("seekdir = %v, want ENOTDIR", errno)
	}
}

// A directory handle is refused for a non-directory node, and each directory
// kind serves its own listing; a directory replaced after the lookup is
// ESTALE.
func TestOpendirHandlePaths__ServeListingsAndReportErrors(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{HostDirs: map[string]bool{"/u": true}}, remote)
	daemonFile(t, remote, "/proj/file", []byte("x"), 0o600)
	fileNode, _ := covLookup(t, root, "/proj/file")
	if _, _, errno := fileNode.OpendirHandle(context.Background(), uint32(os.O_RDONLY)); errno != syscall.ENOTDIR {
		t.Fatalf("opendir on a regular file = %v, want ENOTDIR", errno)
	}

	// A structural union directory with no daemon entry is an empty placeholder.
	union, _ := covLookup(t, root, "/u")
	f, _, errno := union.OpendirHandle(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatalf("opendir of a union placeholder: %v", errno)
	}
	stream, errno := union.Readdir(context.Background())
	if errno != 0 || stream.HasNext() {
		t.Fatalf("union placeholder listing = hasNext %v, %v", stream != nil && stream.HasNext(), errno)
	}
	if stream != nil {
		stream.Close()
	}
	f.(*handle).Release(context.Background())

	// A daemon directory replaced after the lookup is ESTALE.
	daemonFile(t, remote, "/proj/dir/a", []byte("a"), 0o600)
	dirNode, _ := covLookup(t, root, "/proj/dir")
	if err := os.Rename(remote.host("/proj/dir"), remote.host("/proj/moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(remote.host("/proj/dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, errno := dirNode.OpendirHandle(context.Background(), uint32(os.O_RDONLY)); errno != syscall.ESTALE {
		t.Fatalf("opendir of a replaced daemon directory = %v, want ESTALE", errno)
	}

	// A host directory handle lists the pinned tree.
	dir := t.TempDir()
	covWriteHost(t, dir, "one", []byte("1"), 0o600)
	covWriteHost(t, dir, "two", []byte("2"), 0o600)
	hostNode, _ := covLookup(t, covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t)), dir)
	hostStream, errno := hostNode.Readdir(context.Background())
	if errno != 0 {
		t.Fatalf("host readdir: %v", errno)
	}
	names := map[string]bool{}
	for hostStream.HasNext() {
		entry, errno := hostStream.Next()
		if errno != 0 {
			t.Fatal(errno)
		}
		names[entry.Name] = true
	}
	hostStream.Close()
	if !names["one"] || !names["two"] {
		t.Fatalf("host listing = %v", names)
	}

}

// Next past the end of a stream is a zero entry, not an error.
func TestDirStreamPastEnd__ReturnsZeroEntry(t *testing.T) {
	stream := &dirStream{h: &handle{ents: []proto.DirEntry{{Name: "a", Mode: proto.SIFREG}}}, offset: 1}
	if stream.HasNext() {
		t.Fatal("an exhausted stream still had an entry")
	}
	entry, errno := stream.Next()
	if errno != 0 || entry.Name != "" || entry.Mode != 0 {
		t.Fatalf("next past the end = %+v, %v", entry, errno)
	}
}

// Fsyncdir syncs a placeholder trivially, a daemon directory through the
// daemon, and reports daemon failures.
func TestFsyncdirPaths__SyncDaemonDirectoryAndMapFailures(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{HostDirs: map[string]bool{"/u": true}}, remote)
	union, _ := covLookup(t, root, "/u")
	f, _, errno := union.OpendirHandle(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatal(errno)
	}
	if errno := f.(*handle).Fsyncdir(context.Background(), 0); errno != 0 {
		t.Fatalf("fsyncdir of a placeholder = %v, want success", errno)
	}
	f.(*handle).Release(context.Background())

	daemonFile(t, remote, "/proj/dir/a", []byte("a"), 0o600)
	dirNode, _ := covLookup(t, root, "/proj/dir")
	df, _, errno := dirNode.OpendirHandle(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatal(errno)
	}
	if errno := df.(*handle).Fsyncdir(context.Background(), 0); errno != 0 {
		t.Fatalf("fsyncdir of a daemon directory = %v, want success", errno)
	}
	df.(*handle).Release(context.Background())

	for _, c := range []struct {
		name string
		hook func(*proto.FxReq, int) (*proto.FxResp, error, bool)
		want syscall.Errno
	}{
		{"daemon errno", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return covErr(syscall.EACCES), nil, true }, syscall.EACCES},
		{"transport", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, syscall.EIO, true }, syscall.EIO},
	} {
		hook := &covHookRemote{mappedRemote: remote}
		hook.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
			if req.Op == proto.FxFsync {
				return c.hook(req, nth)
			}
			return nil, nil, false
		}
		n, _ := covLookup(t, covRoot(t, &Layout{}, hook), "/proj/dir")
		hh, _, errno := n.OpendirHandle(context.Background(), uint32(os.O_RDONLY))
		if errno != 0 {
			t.Fatal(errno)
		}
		if errno := hh.(*handle).Fsyncdir(context.Background(), 0); errno != c.want {
			t.Fatalf("%s: fsyncdir = %v, want %v", c.name, errno, c.want)
		}
		hh.(*handle).Release(context.Background())
	}
}

// Opendir on a daemon directory whose name is gone is ENOENT.
func TestOpendirMissingDaemonDirectory__ReturnsENOENT(t *testing.T) {
	remote := covDaemon(t)
	root := covRoot(t, &Layout{}, remote)
	parent, _ := covLookup(t, root, "/")
	inode, errno := parent.Mkdir(context.Background(), "gone", 0o755, &fuse.EntryOut{})
	if errno != 0 {
		t.Fatalf("mkdir: %v", errno)
	}
	node := inode.Operations().(*Node)
	if err := os.Remove(remote.host("/gone")); err != nil {
		t.Fatal(err)
	}
	if _, _, errno := node.OpendirHandle(context.Background(), uint32(os.O_RDONLY)); errno != syscall.ENOENT {
		t.Fatalf("opendir of a removed daemon directory = %v, want ENOENT", errno)
	}
}

// A host directory node whose backing was removed is ENOENT.
func TestOpendirMissingHostDirectory__ReturnsENOENT(t *testing.T) {
	base := t.TempDir()
	sub := filepath.Join(base, "gone")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	root := covRoot(t, &Layout{Local: fixedLocal(base)}, covDaemon(t))
	parent, _ := covLookup(t, root, base)
	node, _, errno := lookupChild(t, parent, "gone")
	if errno != 0 {
		t.Fatalf("lookup gone: %v", errno)
	}
	if err := os.Remove(sub); err != nil {
		t.Fatal(err)
	}
	if _, _, errno := node.OpendirHandle(context.Background(), uint32(os.O_RDONLY)); errno != syscall.ENOENT {
		t.Fatalf("opendir of a removed host directory = %v, want ENOENT", errno)
	}
}

// DirStream.Close releases the handle exactly once even when called twice.
func TestDirStreamClose__ReleasesHandleOnce(t *testing.T) {
	remote := covDaemon(t)
	daemonFile(t, remote, "/proj/a", []byte("a"), 0o600)
	node, _ := covLookup(t, covRoot(t, &Layout{}, remote), "/proj")
	stream, errno := node.Readdir(context.Background())
	if errno != 0 {
		t.Fatal(errno)
	}
	before := covDaemonCalls(remote)
	stream.Close()
	stream.Close()
	if got := covDaemonCalls(remote) - before; got != 1 {
		t.Fatalf("stream close sent %d requests, want 1", got)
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
