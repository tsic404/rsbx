package fusefs

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"github.com/hanwen/go-fuse/v2/fuse"

	"rsbx/internal/daemon"
	"rsbx/internal/proto"
	"rsbx/internal/rpc"
)

// batchScopedRemote is the real batching client against a real daemon, with a
// counter in front. A local write must not reach any of these methods.
type batchScopedRemote struct {
	fs    *rpc.FS
	mu    sync.Mutex
	calls int
	ops   map[byte]int
}

func (r *batchScopedRemote) noteCall() {
	r.mu.Lock()
	r.calls++
	r.mu.Unlock()
}

func (r *batchScopedRemote) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func (r *batchScopedRemote) reset() {
	r.mu.Lock()
	r.calls = 0
	r.ops = nil
	r.mu.Unlock()
}

func (r *batchScopedRemote) Do(req *proto.FxReq) (*proto.FxResp, error) {
	r.noteCall()
	r.mu.Lock()
	if r.ops == nil {
		r.ops = map[byte]int{}
	}
	r.ops[req.Op]++
	r.mu.Unlock()
	return r.fs.Do(req)
}

func (r *batchScopedRemote) ReadFile(p string) ([]byte, proto.Attr, error) {
	r.noteCall()
	return r.fs.ReadFile(p)
}

func (r *batchScopedRemote) WriteFile(p string, data []byte) error {
	r.noteCall()
	return r.fs.WriteFile(p, data)
}

func newBatchingRemote(t *testing.T, targets []string) *batchScopedRemote {
	t.Helper()
	sockDir, err := os.MkdirTemp("", "rsbx-batch-scope-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "daemon.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	srv := &daemon.Server{Logf: func(string, ...any) {}}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.ServeConn(conn)
		}
	}()
	fs := rpc.NewFS(rpc.Target{Socket: sock})
	fs.EnableWriteObservation(filepath.Join(sockDir, "obs-report.json"), "sess-batch-scope")
	fs.SetSession("sess-batch-scope")
	fs.SetWriteBatch(targets)
	t.Cleanup(func() { _ = fs.Close() })
	return &batchScopedRemote{fs: fs}
}

func TestLocalTreeWriteWithBatchEnabled__MakesNoRemoteRequest(t *testing.T) {
	dir := t.TempDir()
	existing := covWriteHost(t, dir, "existing.txt", []byte("before"), 0o600)
	before := statHostFile(t, existing)
	remote := newBatchingRemote(t, []string{dir, "/scratch/prepare"})
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, remote)

	fileNode, _ := covLookup(t, root, existing)
	parentNode, _ := covLookup(t, root, dir)
	remote.reset()
	h, _, errno := fileNode.Open(context.Background(), uint32(os.O_WRONLY|os.O_TRUNC))
	if errno != 0 {
		t.Fatalf("open local file: %v", errno)
	}
	if _, errno := fileNode.Write(context.Background(), h, []byte("after"), 0); errno != 0 {
		t.Fatalf("write local file: %v", errno)
	}
	h.(*handle).Release(context.Background())

	newInode, newHandle, _, errno := parentNode.Create(context.Background(), "new.txt", uint32(os.O_WRONLY|os.O_CREATE), 0o640, &fuse.EntryOut{})
	if errno != 0 {
		t.Fatalf("create local file: %v", errno)
	}
	if _, errno := newInode.Operations().(*Node).Write(context.Background(), newHandle, []byte("created"), 0); errno != 0 {
		t.Fatalf("write created local file: %v", errno)
	}
	newHandle.(*handle).Release(context.Background())

	if got := remote.callCount(); got != 0 {
		t.Fatalf("local tree write made %d remote calls, want 0: %+v", got, remote.ops)
	}
	if got, err := os.ReadFile(existing); err != nil || string(got) != "after" {
		t.Fatalf("existing host file = %q, %v", got, err)
	}
	after := statHostFile(t, existing)
	if after.Mode != before.Mode || after.Uid != before.Uid || after.Gid != before.Gid || after.Ino != before.Ino {
		t.Fatalf("host file identity changed: before %+v after %+v", before, after)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "new.txt")); err != nil || string(got) != "created" {
		t.Fatalf("created host file = %q, %v", got, err)
	}
	snap := remote.fs.WriteObservationSnapshot()
	if snap.Version != 1 || snap.SessionID != "sess-batch-scope" || len(snap.Operations) != 0 || len(snap.Exchanges) != 0 {
		t.Fatalf("local write recorded remote observations: %+v", snap)
	}
}

func TestReadOnlyTargetWriteWithBatchEnabled__RejectedWithoutRemoteRequest(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("original"), 0o644)
	before := statHostFile(t, file)
	// The read-only tree is listed as a batch target too, so a matching target
	// cannot excuse a write the view must refuse before contacting the daemon.
	remote := newBatchingRemote(t, []string{dir, "/scratch/prepare"})
	root := covRoot(t, &Layout{Local: readOnlyTree{prefix: dir}}, remote)

	node, _ := covLookup(t, root, file)
	parent, _ := covLookup(t, root, dir)
	remote.reset()
	if _, _, errno := node.Open(context.Background(), uint32(os.O_WRONLY)); errno != syscall.EROFS {
		t.Fatalf("write open of read-only target = %v, want EROFS", errno)
	}
	if _, _, _, errno := parent.Create(context.Background(), "new", uint32(os.O_WRONLY|os.O_CREATE), 0o600, &fuse.EntryOut{}); errno != syscall.EROFS {
		t.Fatalf("create in read-only target = %v, want EROFS", errno)
	}
	if got := remote.callCount(); got != 0 {
		t.Fatalf("rejected read-only write made %d remote calls, want 0: %+v", got, remote.ops)
	}
	if got, err := os.ReadFile(file); err != nil || string(got) != "original" {
		t.Fatalf("read-only host file = %q, %v; want original bytes", got, err)
	}
	after := statHostFile(t, file)
	if after.Mode != before.Mode || after.Uid != before.Uid || after.Gid != before.Gid || after.Size != before.Size {
		t.Fatalf("read-only host file changed: before %+v after %+v", before, after)
	}
	if _, err := os.Stat(filepath.Join(dir, "new")); !os.IsNotExist(err) {
		t.Fatalf("rejected create left a host file: %v", err)
	}
}

func statHostFile(t *testing.T, path string) syscall.Stat_t {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		t.Fatal(err)
	}
	return st
}
