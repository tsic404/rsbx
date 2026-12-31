package rpc

import (
	"os"
	"sync"
	"testing"
	"time"

	"rsbx/internal/proto"
)

func TestRemoteWriteBatch__ShortBatchResultIsMarkedBatched(t *testing.T) {
	widenBatchWindow(t, 20*time.Millisecond)
	d := startBatchTestDaemon(t)
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	h1 := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	h2 := openForWrite(t, fs, "/scratch/prepare/b", uint32(os.O_WRONLY))
	d.mu.Lock()
	d.pwriteHook = func(req *proto.FxReq) *proto.FxResp {
		count := uint32(len(req.Data))
		if req.Handle == h1 {
			count = 2
		}
		return &proto.FxResp{ID: req.ID, Kind: proto.KOk, Count: count}
	}
	d.mu.Unlock()
	var wg sync.WaitGroup
	results := map[uint64]*proto.FxResp{}
	var mu sync.Mutex
	for _, h := range []uint64{h1, h2} {
		wg.Add(1)
		go func(h uint64) {
			defer wg.Done()
			resp, err := pwrite(fs, h, []byte("abcd"), 0)
			if err != nil {
				t.Errorf("write %d: %v", h, err)
				return
			}
			mu.Lock()
			results[h] = resp
			mu.Unlock()
		}(h)
	}
	wg.Wait()
	if len(results) != 2 {
		t.Fatalf("results = %v", results)
	}
	if results[h1].Count != 2 || !results[h1].Batched {
		t.Fatalf("short batch result = %+v, want Count 2 and Batched true", results[h1])
	}
	if results[h2].Count != 4 || !results[h2].Batched {
		t.Fatalf("full batch result = %+v, want Count 4 and Batched true", results[h2])
	}
}
