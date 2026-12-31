//go:build linux

package fusefs

import (
	"context"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"

	"rsbx/internal/proto"
)

type benchStatfsRemote struct {
	dir     string
	queries atomic.Int64
}

func (r *benchStatfsRemote) Do(req *proto.FxReq) (*proto.FxResp, error) {
	switch req.Op {
	case proto.FxStat:
		return &proto.FxResp{
			ID:   req.ID,
			Kind: proto.KStat,
			Attr: proto.Attr{Mode: proto.SIFDIR | 0o755, Ino: 1, Dev: 1},
		}, nil
	case proto.FxStatfs:
		r.queries.Add(1)
		stats, err := statfsPath(r.dir)
		if err != nil {
			return nil, err
		}
		return &proto.FxResp{
			ID:     req.ID,
			Kind:   proto.KStatfs,
			Statfs: stats,
		}, nil
	default:
		return &proto.FxResp{ID: req.ID, Kind: proto.KErr, Errno: uint32(syscall.ENOENT)}, nil
	}
}

func (*benchStatfsRemote) ReadFile(string) ([]byte, proto.Attr, error) {
	return nil, proto.Attr{}, syscall.ENOSYS
}

func (*benchStatfsRemote) WriteFile(string, []byte) error {
	return syscall.ENOSYS
}

func BenchmarkStatfsRemoteRetention(b *testing.B) {
	remote := &benchStatfsRemote{dir: b.TempDir()}
	root := NewRoot(&Layout{Remote: remote})
	defer root.Close()
	fs.NewNodeFS(root, &fs.Options{})
	child, errno := root.Lookup(context.Background(), "data", &fuse.EntryOut{})
	if errno != 0 {
		b.Fatalf("lookup data: %v", errno)
	}
	node, ok := child.Operations().(*Node)
	if !ok {
		b.Fatal("lookup data returned non-fusefs node")
	}
	var out fuse.StatfsOut
	if errno := node.Statfs(context.Background(), &out); errno != 0 {
		b.Fatalf("warming statfs: %v", errno)
	}
	remote.queries.Store(0)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if errno := node.Statfs(context.Background(), &out); errno != 0 {
			b.Fatalf("statfs: %v", errno)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(remote.queries.Load())/float64(b.N), "queries/op")
}
