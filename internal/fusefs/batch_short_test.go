package fusefs

import (
	"context"
	"os"
	"sync"
	"testing"

	"github.com/hanwen/go-fuse/v2/fs"

	"rsbx/internal/fsremote"
	"rsbx/internal/proto"
)

type shortWriteRemote struct {
	*mappedRemote
	mu           sync.Mutex
	paths        map[uint64]string
	batchSettled bool
	shortFirst   bool
	shortUsed    bool
	pwriteCalls  int
}

func (r *shortWriteRemote) Do(req *proto.FxReq) (*proto.FxResp, error) {
	if req.Op == proto.FxOpen {
		resp, err := r.mappedRemote.Do(req)
		if err == nil && resp != nil && resp.Kind == proto.KHandle {
			r.mu.Lock()
			if r.paths == nil {
				r.paths = map[uint64]string{}
			}
			r.paths[resp.Handle] = req.Path
			r.mu.Unlock()
		}
		return resp, err
	}
	if req.Op != proto.FxPwrite {
		return r.mappedRemote.Do(req)
	}
	r.mu.Lock()
	r.pwriteCalls++
	short := r.shortFirst && !r.shortUsed
	if short {
		r.shortUsed = true
	}
	p := r.paths[req.Handle]
	r.mu.Unlock()
	if short {
		f, err := os.OpenFile(r.host(p), os.O_RDWR, 0)
		if err != nil {
			return nil, err
		}
		_, werr := f.WriteAt(req.Data[:2], req.Offset)
		cerr := f.Close()
		if werr != nil {
			return nil, werr
		}
		if cerr != nil {
			return nil, cerr
		}
		return &proto.FxResp{ID: req.ID, Kind: proto.KOk, Count: 2, Batched: r.batchSettled}, nil
	}
	return r.mappedRemote.Do(req)
}

func (r *shortWriteRemote) pwriteCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pwriteCalls
}

func newShortWriteRoot(t *testing.T) (*Node, *shortWriteRemote) {
	t.Helper()
	remote := &shortWriteRemote{mappedRemote: &mappedRemote{server: fsremote.NewServer(), root: t.TempDir()}}
	root := NewRoot(&Layout{Remote: remote})
	if err := root.Err(); err != nil {
		root.Close()
		remote.server.Close()
		t.Fatal(err)
	}
	fs.NewNodeFS(root, &fs.Options{})
	t.Cleanup(func() {
		root.Close()
		remote.server.Close()
	})
	return root, remote
}

func TestWriteShortBatchItem__SettlesConfirmedCountWithoutRemainder(t *testing.T) {
	t.Run("batched short write returns confirmed count and sends no remainder", func(t *testing.T) {
		root, remote := newShortWriteRoot(t)
		daemonFile(t, remote.mappedRemote, "/work/f", []byte("01234567"), 0o644)
		node, _ := lookupNode(t, root, "/work/f")
		h, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
		if errno != 0 {
			t.Fatalf("open: %v", errno)
		}
		defer h.(*handle).Release(context.Background())
		remote.mu.Lock()
		remote.batchSettled = true
		remote.shortFirst = true
		remote.mu.Unlock()
		n, errno := node.Write(context.Background(), h, []byte("AAAA"), 0)
		if errno != 0 || n != 2 {
			t.Fatalf("batched short write = %d, %v, want 2, 0", n, errno)
		}
		if calls := remote.pwriteCount(); calls != 1 {
			t.Fatalf("batched short write emitted %d pwrite frames, want 1 (no remainder)", calls)
		}
		remote.mu.Lock()
		remote.shortFirst = false
		remote.mu.Unlock()
		n, errno = node.Write(context.Background(), h, []byte("BBBB"), 0)
		if errno != 0 || n != 4 {
			t.Fatalf("later intersecting write = %d, %v, want 4, 0", n, errno)
		}
		data, err := os.ReadFile(remote.host("/work/f"))
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != "BBBB4567" {
			t.Fatalf("bytes after intersecting writes = %q, want BBBB4567", data)
		}
	})

	t.Run("non-batch short write keeps remainder retry", func(t *testing.T) {
		root, remote := newShortWriteRoot(t)
		daemonFile(t, remote.mappedRemote, "/work/f", []byte("01234567"), 0o644)
		node, _ := lookupNode(t, root, "/work/f")
		h, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
		if errno != 0 {
			t.Fatalf("open: %v", errno)
		}
		defer h.(*handle).Release(context.Background())
		remote.mu.Lock()
		remote.batchSettled = false
		remote.shortFirst = true
		remote.mu.Unlock()
		n, errno := node.Write(context.Background(), h, []byte("AAAA"), 0)
		if errno != 0 || n != 4 {
			t.Fatalf("non-batch short write = %d, %v, want 4, 0", n, errno)
		}
		if calls := remote.pwriteCount(); calls != 2 {
			t.Fatalf("non-batch short write emitted %d pwrite frames, want 2", calls)
		}
		data, err := os.ReadFile(remote.host("/work/f"))
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != "AAAA4567" {
			t.Fatalf("bytes after non-batch retry = %q, want AAAA4567", data)
		}
	})
}
