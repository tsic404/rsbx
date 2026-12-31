package rpc

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"rsbx/internal/proto"
)

// batchTestDaemon is a small wire-level peer for the client batching tests.
// It records exactly which frames the client emitted, so assertions can check
// that a batch is one exchange and that unsent writes produce no exchange.
type batchTestDaemon struct {
	socket string

	mu                sync.Mutex
	accepts           int
	conns             []net.Conn
	caps              bool
	capFrames         int
	singles           []*proto.FxReq
	hpaths            []*proto.FxReq
	batches           []*proto.BatchReq
	batchExecuted     int
	batchRejected     int
	moveBeforeBatch   map[uint64]string
	handles           map[uint64]uint32
	paths             map[uint64]string
	aliases           map[string]string
	files             map[string][]byte
	useFiles          bool
	nextHandle        uint64
	pwriteHook        func(req *proto.FxReq) *proto.FxResp
	batchDelay        time.Duration
	dropBatch         bool
	badBatch          bool
	badID             bool
	badCount          bool
	invalidKind       byte
	dropItem          bool
	dropAfterExecute  bool
	concurrentSingles bool
	pauseFirstSingle  bool
	releaseSingle     chan struct{}
	closed            bool
}

func startBatchTestDaemon(t *testing.T) *batchTestDaemon {
	t.Helper()
	dir, err := os.MkdirTemp("", "rsbx-batch-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	d := &batchTestDaemon{socket: filepath.Join(dir, "daemon.sock"), caps: true, handles: map[uint64]uint32{}, paths: map[uint64]string{}, files: map[string][]byte{}}
	ln, err := net.Listen("unix", d.socket)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			d.mu.Lock()
			d.accepts++
			d.conns = append(d.conns, conn)
			d.mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				d.serve(conn)
			}()
		}
	}()
	t.Cleanup(wg.Wait)
	t.Cleanup(func() { ln.Close() })
	return d
}

func (d *batchTestDaemon) serve(conn net.Conn) {
	defer conn.Close()
	var wmu sync.Mutex
	write := func(typ byte, p []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		return proto.WriteFrame(conn, typ, p)
	}
	for {
		f, err := proto.ReadFrame(conn)
		if err != nil {
			return
		}
		switch f.Type {
		case proto.TSession, proto.TWatch:
		case proto.TCap:
			d.mu.Lock()
			d.capFrames++
			caps := d.caps
			d.mu.Unlock()
			if caps {
				write(proto.TCapAck, proto.CapPayload(proto.CapWriteBatch))
			}
		case proto.TFxReq:
			req, err := proto.DecodeFxReq(f.Payload)
			if err != nil {
				return
			}
			d.mu.Lock()
			if req.Op == 31 {
				d.hpaths = append(d.hpaths, req)
			} else {
				d.singles = append(d.singles, req)
			}
			concurrent := d.concurrentSingles
			d.mu.Unlock()
			serveOne := func() {
				pause := false
				var release chan struct{}
				d.mu.Lock()
				if req.Op == proto.FxPwrite && d.pauseFirstSingle {
					d.pauseFirstSingle = false
					pause = true
					release = d.releaseSingle
				}
				d.mu.Unlock()
				if pause && release != nil {
					<-release
				}
				resp := d.handle(req)
				if err := write(proto.TFxResp, resp.Encode()); err != nil {
					return
				}
			}
			if concurrent {
				go serveOne()
			} else {
				serveOne()
			}
		case proto.TBatchReq:
			batch, err := proto.DecodeBatchReq(f.Payload)
			if err != nil {
				return
			}
			d.mu.Lock()
			d.batches = append(d.batches, batch)
			delay, drop, bad, badID, badCount, invalidKind, dropItem, dropAfterExecute := d.batchDelay, d.dropBatch, d.badBatch, d.badID, d.badCount, d.invalidKind, d.dropItem, d.dropAfterExecute
			d.mu.Unlock()
			go func() {
				if delay > 0 {
					time.Sleep(delay)
				}
				d.mu.Lock()
				for h, to := range d.moveBeforeBatch {
					if _, ok := d.paths[h]; ok {
						d.paths[h] = to
					}
				}
				d.moveBeforeBatch = nil
				d.mu.Unlock()
				if dropAfterExecute {
					for _, item := range batch.Items {
						if item.Op != proto.FxPwrite || !d.batchTargetConfirmed(item) {
							continue
						}
						d.handle(item)
					}
					conn.Close()
					return
				}
				if drop {
					conn.Close()
					return
				}
				resp := &proto.BatchResp{ID: batch.ID}
				for _, item := range batch.Items {
					var r *proto.FxResp
					if invalidKind != 0 {
						r = &proto.FxResp{ID: item.ID, Kind: invalidKind}
					} else if item.Op != proto.FxPwrite {
						r = &proto.FxResp{ID: item.ID, Kind: proto.KErr, Err: "batch item is not a write", Errno: uint32(syscall.EINVAL)}
					} else if actual, ok := d.handlePath(item.Handle); !ok {
						r = &proto.FxResp{ID: item.ID, Kind: proto.KErr, Errno: uint32(syscall.EBADF)}
					} else if item.Path == "" || actual != item.Path {
						r = &proto.FxResp{ID: item.ID, Kind: proto.KErr, Err: "batch write target is not confirmed", Errno: uint32(syscall.EACCES)}
						d.mu.Lock()
						d.batchRejected++
						d.mu.Unlock()
					} else {
						r = d.handle(item)
						d.mu.Lock()
						d.batchExecuted++
						d.mu.Unlock()
					}
					if badID {
						r.ID = item.ID + 100000
					}
					if badCount && item.Op == proto.FxPwrite {
						r.Kind = proto.KOk
						r.Errno = 0
						r.Count = uint32(len(item.Data)) + 1
					}
					resp.Items = append(resp.Items, r)
				}
				if dropItem && len(resp.Items) > 1 {
					resp.Items = resp.Items[:len(resp.Items)-1]
				}
				if bad {
					// Truncate the encoded response so the client sees an invalid
					// batch reply rather than a valid partial set.
					enc := resp.Encode()
					write(proto.TBatchResp, enc[:len(enc)/2])
					return
				}
				write(proto.TBatchResp, resp.Encode())
			}()
		}
	}
}

func (d *batchTestDaemon) handlePath(handle uint64) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	p, ok := d.paths[handle]
	return p, ok
}

func (d *batchTestDaemon) batchTargetConfirmed(item *proto.FxReq) bool {
	actual, ok := d.handlePath(item.Handle)
	return ok && item.Path != "" && actual == item.Path
}

func (d *batchTestDaemon) handle(req *proto.FxReq) *proto.FxResp {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch req.Op {
	case proto.FxOpen:
		d.nextHandle++
		h := d.nextHandle
		d.handles[h] = req.Flags
		p := req.Path
		if target, ok := d.aliases[req.Path]; ok {
			p = target
		}
		d.paths[h] = p
		if d.useFiles {
			if _, ok := d.files[req.Path]; !ok {
				d.files[req.Path] = nil
			}
		}
		created := req.Flags&uint32(syscall.O_CREAT) != 0
		return &proto.FxResp{ID: req.ID, Kind: proto.KHandle, Handle: h, Created: created, Attr: proto.Attr{Dev: 1, Ino: h, Mode: proto.SIFREG | 0o644, Size: uint64(len(d.files[req.Path]))}}
	case 31:
		p, ok := d.paths[req.Handle]
		if !ok {
			return &proto.FxResp{ID: req.ID, Kind: proto.KErr, Errno: uint32(syscall.EBADF)}
		}
		return &proto.FxResp{ID: req.ID, Kind: proto.KLink, Data: []byte(p), Handle: req.Handle}
	case proto.FxClose:
		delete(d.handles, req.Handle)
		delete(d.paths, req.Handle)
		return &proto.FxResp{ID: req.ID, Kind: proto.KOk}
	case proto.FxPwrite:
		if d.useFiles {
			p := d.paths[req.Handle]
			buf := d.files[p]
			end := int(req.Offset) + len(req.Data)
			if end > len(buf) {
				next := make([]byte, end)
				copy(next, buf)
				buf = next
			}
			copy(buf[int(req.Offset):], req.Data)
			d.files[p] = buf
			return &proto.FxResp{ID: req.ID, Kind: proto.KOk, Count: uint32(len(req.Data))}
		}
		if d.pwriteHook != nil {
			return d.pwriteHook(req)
		}
		return &proto.FxResp{ID: req.ID, Kind: proto.KOk, Count: uint32(len(req.Data))}
	case proto.FxPread:
		if d.useFiles {
			buf := d.files[d.paths[req.Handle]]
			off := int(req.Offset)
			if off >= len(buf) {
				return &proto.FxResp{ID: req.ID, Kind: proto.KData}
			}
			end := off + int(req.Size)
			if end > len(buf) {
				end = len(buf)
			}
			data := append([]byte(nil), buf[off:end]...)
			return &proto.FxResp{ID: req.ID, Kind: proto.KData, Data: data, Count: uint32(len(data))}
		}
		return &proto.FxResp{ID: req.ID, Kind: proto.KOk}
	case proto.FxRename:
		for h, p := range d.paths {
			if p == req.Path {
				d.paths[h] = req.Arg
			}
			if strings.HasPrefix(p, req.Path+"/") {
				d.paths[h] = req.Arg + strings.TrimPrefix(p, req.Path)
			}
		}
		return &proto.FxResp{ID: req.ID, Kind: proto.KOk}
	default:
		return &proto.FxResp{ID: req.ID, Kind: proto.KOk}
	}
}

func (d *batchTestDaemon) snapshot() (caps, singles, batches int, reqs []*proto.FxReq, batchReqs []*proto.BatchReq) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.capFrames, len(d.singles), len(d.batches), append([]*proto.FxReq{}, d.singles...), append([]*proto.BatchReq{}, d.batches...)
}

func (d *batchTestDaemon) target() Target { return Target{Socket: d.socket} }

func (d *batchTestDaemon) closeConnections() {
	d.mu.Lock()
	conns := append([]net.Conn(nil), d.conns...)
	d.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
}

func testFS(t *testing.T, d *batchTestDaemon, targets []string, obsPath string) *FS {
	t.Helper()
	fs := NewFS(d.target())
	fs.SetSession("sess")
	fs.SetWriteBatch(targets)
	if obsPath == "" {
		obsPath = filepath.Join(t.TempDir(), "obs.json")
	}
	fs.EnableWriteObservation(obsPath, "sess-1")
	t.Cleanup(func() { fs.Close() })
	return fs
}

func openForWrite(t *testing.T, fs *FS, p string, flags uint32) uint64 {
	t.Helper()
	resp, err := fs.Do(&proto.FxReq{Op: proto.FxOpen, Path: p, Flags: flags})
	if err != nil {
		t.Fatalf("open %s: %v", p, err)
	}
	if resp.Kind != proto.KHandle || resp.Handle == 0 {
		t.Fatalf("open %s kind=%v handle=%d", p, resp.Kind, resp.Handle)
	}
	return resp.Handle
}

func pwrite(fs *FS, h uint64, data []byte, off int64) (*proto.FxResp, error) {
	return fs.Do(&proto.FxReq{Op: proto.FxPwrite, Handle: h, Data: data, Offset: off})
}

func widenBatchWindow(t *testing.T, d time.Duration) {
	old := batchWindow
	batchWindow = d
	t.Cleanup(func() { batchWindow = old })
}

func TestRemoteWriteBatch__TwoWritesFormOneExchange(t *testing.T) {
	widenBatchWindow(t, 25*time.Millisecond)
	d := startBatchTestDaemon(t)
	obsPath := filepath.Join(t.TempDir(), "write-obs.json")
	fs := testFS(t, d, []string{"/scratch/prepare"}, obsPath)
	h1 := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	h2 := openForWrite(t, fs, "/scratch/prepare/sub/b", uint32(os.O_WRONLY))
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, h := range []uint64{h1, h2} {
		wg.Add(1)
		go func(h uint64) {
			defer wg.Done()
			resp, err := pwrite(fs, h, []byte("abcd"), 0)
			if err == nil && resp.Count != 4 {
				err = errors.New("unexpected count")
			}
			errs <- err
		}(h)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	_, singles, batches, reqs, batchReqs := d.snapshot()
	batchedSingles := 0
	for _, r := range reqs {
		if r.Op == proto.FxPwrite {
			batchedSingles++
		}
	}
	if batchedSingles != 0 || singles != 2 /* two opens */ {
		if batchedSingles != 0 {
			t.Fatalf("pwrite sent as single: %d", batchedSingles)
		}
	}
	if batches != 1 {
		t.Fatalf("batches = %d, want 1 (singles=%d)", batches, singles)
	}
	if len(batchReqs[0].Items) != 2 {
		t.Fatalf("batch items = %d, want 2", len(batchReqs[0].Items))
	}
	payload := 0
	for _, it := range batchReqs[0].Items {
		payload += len(it.Data)
	}
	if payload != 8 {
		t.Fatalf("batch payload = %d, want 8", payload)
	}
	if err := fs.PublishWriteObservation(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	data, err := os.ReadFile(obsPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc WriteObservation
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != 1 || doc.SessionID != "sess-1" {
		t.Fatalf("report header = %+v", doc)
	}
	batchExchanges := 0
	for _, ex := range doc.Exchanges {
		if ex.Mode == "batch" {
			batchExchanges++
			if ex.Items != 2 || ex.PayloadBytes != 8 || ex.Outcome != "reply" || ex.Reason != nil || ex.Op != "write" {
				t.Fatalf("batch exchange = %+v", ex)
			}
		}
	}
	if batchExchanges != 1 {
		t.Fatalf("batch exchanges = %d, want 1", batchExchanges)
	}
	writes := 0
	for _, op := range doc.Operations {
		if op.Op == "write" {
			writes++
			if op.Result != "ok" || op.Mode != "batch" || op.LatencyMS < 0 || op.CollectMS < 0 {
				t.Fatalf("write operation = %+v", op)
			}
		}
	}
	if writes != 2 {
		t.Fatalf("write operations = %d, want 2", writes)
	}
}

func TestRemoteWriteBatch__SingletonUsesOriginalSingleProtocol(t *testing.T) {
	d := startBatchTestDaemon(t)
	obsPath := filepath.Join(t.TempDir(), "obs.json")
	fs := testFS(t, d, []string{"/scratch/prepare"}, obsPath)
	h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	if _, err := pwrite(fs, h, []byte("xy"), 0); err != nil {
		t.Fatal(err)
	}
	_, singles, batches, reqs, _ := d.snapshot()
	if batches != 0 {
		t.Fatalf("batches = %d, want 0 (singleton must use single protocol)", batches)
	}
	singleWrites := 0
	for _, r := range reqs {
		if r.Op == proto.FxPwrite {
			singleWrites++
		}
	}
	if singleWrites != 1 || singles != 2 {
		t.Fatalf("single writes=%d singles=%d", singleWrites, singles)
	}
	snap := fs.WriteObservationSnapshot()
	if len(snap.Exchanges) != 1 || snap.Exchanges[0].Mode != "single" || snap.Exchanges[0].Reason == nil || *snap.Exchanges[0].Reason != "singleton" {
		t.Fatalf("singleton exchange = %+v", snap.Exchanges)
	}
}

func TestRemoteWriteBatch__DisabledStaysSinglesWithoutCapabilityFrame(t *testing.T) {
	d := startBatchTestDaemon(t)
	fs := testFS(t, d, nil, "")
	h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	for i := 0; i < 2; i++ {
		if _, err := pwrite(fs, h, []byte("abcd"), int64(i*4)); err != nil {
			t.Fatal(err)
		}
	}
	caps, _, batches, _, _ := d.snapshot()
	if caps != 0 || batches != 0 {
		t.Fatalf("cap frames=%d batches=%d, want 0/0", caps, batches)
	}
	snap := fs.WriteObservationSnapshot()
	if len(snap.Exchanges) != 2 {
		t.Fatalf("exchanges = %d, want 2", len(snap.Exchanges))
	}
	for _, ex := range snap.Exchanges {
		if ex.Mode != "single" || ex.Reason == nil || *ex.Reason != "disabled" {
			t.Fatalf("exchange = %+v", ex)
		}
	}
}

func TestRemoteWriteBatch__UnsupportedPeerFallsBackToSingles(t *testing.T) {
	d := startBatchTestDaemon(t)
	d.mu.Lock()
	d.caps = false
	d.mu.Unlock()
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	for i := 0; i < 2; i++ {
		if _, err := pwrite(fs, h, []byte("abcd"), int64(i*4)); err != nil {
			t.Fatal(err)
		}
	}
	caps, _, batches, _, _ := d.snapshot()
	if caps == 0 {
		t.Fatal("capability was not announced")
	}
	if batches != 0 {
		t.Fatalf("batches = %d, want 0", batches)
	}
	snap := fs.WriteObservationSnapshot()
	if len(snap.Exchanges) != 2 {
		t.Fatalf("exchanges = %d, want 2", len(snap.Exchanges))
	}
	for _, ex := range snap.Exchanges {
		if ex.Mode != "single" || ex.Reason == nil || *ex.Reason != "unsupported" {
			t.Fatalf("exchange = %+v", ex)
		}
	}
}

func TestRemoteWriteBatch__IneligibleWritesStaySingle(t *testing.T) {
	d := startBatchTestDaemon(t)
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	appendH := openForWrite(t, fs, "/scratch/prepare/app", uint32(os.O_WRONLY|syscall.O_APPEND))
	normalH := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	outsideH := openForWrite(t, fs, "/scratch/other/a", uint32(os.O_WRONLY))
	cases := []struct {
		name string
		h    uint64
		data []byte
		off  int64
	}{
		{"append", appendH, []byte("abcd"), 0},
		{"zero length", normalH, nil, 0},
		{"large", normalH, make([]byte, 65537), 0},
		{"outside target", outsideH, []byte("abcd"), 0},
		{"negative offset", normalH, []byte("abcd"), -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := pwrite(fs, tc.h, tc.data, tc.off); err != nil {
				t.Fatalf("write: %v", err)
			}
		})
	}
	_, _, batches, _, _ := d.snapshot()
	if batches != 0 {
		t.Fatalf("batches = %d, want 0", batches)
	}
	snap := fs.WriteObservationSnapshot()
	if len(snap.Exchanges) != len(cases) {
		t.Fatalf("exchanges = %d, want %d", len(snap.Exchanges), len(cases))
	}
	for _, ex := range snap.Exchanges {
		if ex.Mode != "single" || ex.Reason == nil || *ex.Reason != "ineligible" || ex.Outcome != "reply" {
			t.Fatalf("exchange = %+v", ex)
		}
	}
}

func TestRemoteWriteBatch__ItemLimitSealsAt32(t *testing.T) {
	widenBatchWindow(t, 60*time.Millisecond)
	d := startBatchTestDaemon(t)
	// Hold the sealed batch's reply briefly so the 33rd write observes an
	// unresolved batch rather than a new collection window.
	d.mu.Lock()
	d.batchDelay = 30 * time.Millisecond
	d.mu.Unlock()
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	handles := make([]uint64, 33)
	for i := range handles {
		handles[i] = openForWrite(t, fs, "/scratch/prepare/f"+string(rune('a'+i/26))+string(rune('a'+i%26)), uint32(os.O_WRONLY))
	}
	var wg sync.WaitGroup
	errCh := make(chan error, len(handles))
	for _, h := range handles {
		wg.Add(1)
		go func(h uint64) {
			defer wg.Done()
			_, err := pwrite(fs, h, []byte("abcd"), 0)
			errCh <- err
		}(h)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	_, _, batches, _, batchReqs := d.snapshot()
	if batches != 1 {
		t.Fatalf("batches = %d, want 1", batches)
	}
	if len(batchReqs[0].Items) != 32 {
		t.Fatalf("batch items = %d, want 32", len(batchReqs[0].Items))
	}
	snap := fs.WriteObservationSnapshot()
	if len(snap.Exchanges) != 2 {
		t.Fatalf("exchanges = %d, want 2 (one batch, one single)", len(snap.Exchanges))
	}
	var gotBatch, gotSingle bool
	for _, ex := range snap.Exchanges {
		if ex.Mode == "batch" {
			gotBatch = true
			if ex.Items != 32 || ex.PayloadBytes != 128 {
				t.Fatalf("batch exchange = %+v", ex)
			}
		}
		if ex.Mode == "single" {
			gotSingle = true
			if ex.Reason == nil || *ex.Reason != "batch_unavailable" {
				t.Fatalf("single exchange = %+v", ex)
			}
		}
	}
	if !gotBatch || !gotSingle {
		t.Fatalf("exchanges = %+v", snap.Exchanges)
	}
}

func TestRemoteWriteBatch__ByteLimitExactAndOverflow(t *testing.T) {
	widenBatchWindow(t, 40*time.Millisecond)
	d := startBatchTestDaemon(t)
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	h1 := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	h2 := openForWrite(t, fs, "/scratch/prepare/b", uint32(os.O_WRONLY))
	var wg sync.WaitGroup
	for _, item := range []struct {
		h uint64
		n int
	}{{h1, 40960}, {h2, 24576}} {
		wg.Add(1)
		go func(h uint64, n int) {
			defer wg.Done()
			if _, err := pwrite(fs, h, make([]byte, n), 0); err != nil {
				t.Errorf("write: %v", err)
			}
		}(item.h, item.n)
		time.Sleep(3 * time.Millisecond)
	}
	wg.Wait()
	_, _, batches, _, batchReqs := d.snapshot()
	if batches != 1 || len(batchReqs[0].Items) != 2 {
		t.Fatalf("batches=%d items", batches)
	}
	payload := len(batchReqs[0].Items[0].Data) + len(batchReqs[0].Items[1].Data)
	if payload != 65536 {
		t.Fatalf("payload = %d, want 65536", payload)
	}

	// Overflow: a third write that no longer fits must not join. Use a fresh
	// session so the previous exchanges do not mix in.
	d2 := startBatchTestDaemon(t)
	fs2 := testFS(t, d2, []string{"/scratch/prepare"}, "")
	g1 := openForWrite(t, fs2, "/scratch/prepare/a", uint32(os.O_WRONLY))
	g2 := openForWrite(t, fs2, "/scratch/prepare/b", uint32(os.O_WRONLY))
	g3 := openForWrite(t, fs2, "/scratch/prepare/c", uint32(os.O_WRONLY))
	var wg2 sync.WaitGroup
	// Stagger submissions so 40960 and 24576 are the first two items in the
	// window; the third (24577) then finds the batch at the exact 65536 limit
	// and must remain a single write.
	for _, item := range []struct {
		h uint64
		n int
	}{{g1, 40960}, {g2, 24576}, {g3, 24577}} {
		wg2.Add(1)
		go func(h uint64, n int) {
			defer wg2.Done()
			if _, err := pwrite(fs2, h, make([]byte, n), 0); err != nil {
				t.Errorf("write: %v", err)
			}
		}(item.h, item.n)
		time.Sleep(3 * time.Millisecond)
	}
	wg2.Wait()
	_, _, batches2, _, breqs2 := d2.snapshot()
	if batches2 != 1 || len(breqs2[0].Items) != 2 {
		t.Fatalf("overflow batches=%d", batches2)
	}
	snap := fs2.WriteObservationSnapshot()
	if len(snap.Exchanges) != 2 {
		t.Fatalf("overflow exchanges = %d, want 2", len(snap.Exchanges))
	}
}

func TestRemoteWriteBatch__RelatedOpSealsCollectingBatch(t *testing.T) {
	widenBatchWindow(t, 80*time.Millisecond)
	d := startBatchTestDaemon(t)
	obsPath := filepath.Join(t.TempDir(), "obs.json")
	fs := testFS(t, d, []string{"/scratch/prepare"}, obsPath)
	h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	writeDone := make(chan error, 1)
	go func() {
		_, err := pwrite(fs, h, []byte("abcd"), 0)
		writeDone <- err
	}()
	time.Sleep(10 * time.Millisecond)
	if _, err := fs.Do(&proto.FxReq{Op: proto.FxFsync, Handle: h, Arg: "flush"}); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("write: %v", err)
	}
	_, _, batches, _, _ := d.snapshot()
	if batches != 0 {
		t.Fatalf("batches = %d, want 0 (singleton sealed by related op)", batches)
	}
	snap := fs.WriteObservationSnapshot()
	if len(snap.Exchanges) != 2 {
		t.Fatalf("exchanges = %d, want 2", len(snap.Exchanges))
	}
	if snap.Exchanges[0].Op != "write" || snap.Exchanges[0].Mode != "single" || snap.Exchanges[0].Reason == nil || *snap.Exchanges[0].Reason != "singleton" {
		t.Fatalf("write exchange = %+v", snap.Exchanges[0])
	}
	if snap.Exchanges[1].Op != "flush" || snap.Exchanges[1].Mode != "single" {
		t.Fatalf("flush exchange = %+v", snap.Exchanges[1])
	}
	if snap.Exchanges[0].SendMS > snap.Exchanges[1].SendMS {
		t.Fatalf("flush sent before related write: %d > %d", snap.Exchanges[0].SendMS, snap.Exchanges[1].SendMS)
	}
}

func TestRemoteWriteBatch__PartialAndErrorResultsArePerItem(t *testing.T) {
	widenBatchWindow(t, 25*time.Millisecond)
	d := startBatchTestDaemon(t)
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	h1 := openForWrite(t, fs, "/scratch/prepare/short", uint32(os.O_WRONLY))
	h2 := openForWrite(t, fs, "/scratch/prepare/full", uint32(os.O_WRONLY))
	h3 := openForWrite(t, fs, "/scratch/prepare/fail", uint32(os.O_WRONLY))
	d.mu.Lock()
	d.pwriteHook = func(req *proto.FxReq) *proto.FxResp {
		switch req.Handle {
		case h1:
			return &proto.FxResp{ID: req.ID, Kind: proto.KOk, Count: 2}
		case h3:
			return &proto.FxResp{ID: req.ID, Kind: proto.KErr, Err: syscall.ENOSPC.Error(), Errno: uint32(syscall.ENOSPC)}
		default:
			return &proto.FxResp{ID: req.ID, Kind: proto.KOk, Count: uint32(len(req.Data))}
		}
	}
	d.mu.Unlock()
	var wg sync.WaitGroup
	start := make(chan struct{})
	results := map[uint64]string{}
	var mu sync.Mutex
	for _, h := range []uint64{h1, h2, h3} {
		wg.Add(1)
		go func(h uint64) {
			defer wg.Done()
			<-start
			resp, err := pwrite(fs, h, []byte("abcd"), 0)
			res := "ok"
			if err != nil {
				if errors.Is(err, syscall.ENOSPC) {
					res = "enospc"
				} else {
					res = "err:" + err.Error()
				}
			} else if resp != nil && resp.Count == 2 {
				res = "short"
			}
			mu.Lock()
			results[h] = res
			mu.Unlock()
		}(h)
	}
	close(start)
	wg.Wait()
	if results[h1] != "short" || results[h2] != "ok" || results[h3] != "enospc" {
		t.Fatalf("per-item results = %v", results)
	}
	_, _, batches, _, batchReqs := d.snapshot()
	if batches != 1 || len(batchReqs[0].Items) != 3 {
		t.Fatalf("batches=%d", batches)
	}
	snap := fs.WriteObservationSnapshot()
	if len(snap.Exchanges) != 1 || snap.Exchanges[0].Outcome != "reply" || snap.Exchanges[0].Items != 3 {
		t.Fatalf("exchange = %+v", snap.Exchanges)
	}
	seen := map[string]int{}
	for _, op := range snap.Operations {
		if op.Op == "write" {
			seen[op.Result]++
		}
	}
	if seen["short"] != 1 || seen["ok"] != 1 || seen["error"] != 1 {
		t.Fatalf("write results = %v", seen)
	}
}

func TestRemoteWriteBatch__DelayedBatchResponseStillWaits(t *testing.T) {
	widenBatchWindow(t, 20*time.Millisecond)
	d := startBatchTestDaemon(t)
	d.mu.Lock()
	d.batchDelay = 40 * time.Millisecond
	d.mu.Unlock()
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	h1 := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	h2 := openForWrite(t, fs, "/scratch/prepare/b", uint32(os.O_WRONLY))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, h := range []uint64{h1, h2} {
		wg.Add(1)
		go func(h uint64) {
			defer wg.Done()
			<-start
			if _, err := pwrite(fs, h, []byte("abcd"), 0); err != nil {
				t.Errorf("write: %v", err)
			}
		}(h)
	}
	closed := make(chan struct{})
	go func() { wg.Wait(); close(closed) }()
	close(start)
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("batch write timed out waiting for delayed reply")
	}
}

func TestRemoteWriteBatch__CancelBeforeSealSendsNothing(t *testing.T) {
	widenBatchWindow(t, 200*time.Millisecond)
	d := startBatchTestDaemon(t)
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	done := make(chan error, 1)
	go func() {
		_, err := pwrite(fs, h, []byte("abcd"), 0)
		done <- err
	}()
	time.Sleep(15 * time.Millisecond)
	fs.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled write reported success")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled write did not return")
	}
	_, _, batches, reqs, _ := d.snapshot()
	for _, r := range reqs {
		if r.Op == proto.FxPwrite {
			t.Fatal("unsent write reached the daemon")
		}
	}
	if batches != 0 {
		t.Fatalf("batches = %d, want 0", batches)
	}
	snap := fs.WriteObservationSnapshot()
	if len(snap.Exchanges) != 0 {
		t.Fatalf("exchanges = %+v, want none", snap.Exchanges)
	}
	if len(snap.Operations) != 1 || snap.Operations[0].Result != "error" || snap.Operations[0].Mode != "none" {
		t.Fatalf("operations = %+v", snap.Operations)
	}
}

func TestRemoteWriteBatch__DisconnectBeforeReplyFailsWithoutReplay(t *testing.T) {
	widenBatchWindow(t, 20*time.Millisecond)
	d := startBatchTestDaemon(t)
	d.mu.Lock()
	d.batchDelay = 30 * time.Millisecond
	d.dropBatch = true
	d.mu.Unlock()
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	h1 := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	h2 := openForWrite(t, fs, "/scratch/prepare/b", uint32(os.O_WRONLY))
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan error, 2)
	for _, h := range []uint64{h1, h2} {
		wg.Add(1)
		go func(h uint64) {
			defer wg.Done()
			<-start
			_, err := pwrite(fs, h, []byte("abcd"), 0)
			errs <- err
		}(h)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err == nil {
			t.Fatal("write succeeded despite disconnect before reply")
		}
	}
	time.Sleep(50 * time.Millisecond)
	_, _, batches, _, _ := d.snapshot()
	if batches != 1 {
		t.Fatalf("batch sends = %d, want 1 (no replay)", batches)
	}
	snap := fs.WriteObservationSnapshot()
	if len(snap.Exchanges) != 1 || snap.Exchanges[0].Outcome != "no_reply" || snap.Exchanges[0].Mode != "batch" {
		t.Fatalf("exchange = %+v", snap.Exchanges)
	}
}

func TestRemoteWriteBatch__InvalidReplyDropsConnection(t *testing.T) {
	widenBatchWindow(t, 20*time.Millisecond)
	d := startBatchTestDaemon(t)
	d.mu.Lock()
	d.badID = true
	d.mu.Unlock()
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	h1 := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	h2 := openForWrite(t, fs, "/scratch/prepare/b", uint32(os.O_WRONLY))
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan error, 2)
	for _, h := range []uint64{h1, h2} {
		wg.Add(1)
		go func(h uint64) {
			defer wg.Done()
			<-start
			_, err := pwrite(fs, h, []byte("abcd"), 0)
			errs <- err
		}(h)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err == nil {
			t.Fatal("write succeeded on invalid batch reply")
		}
	}
	snap := fs.WriteObservationSnapshot()
	if len(snap.Exchanges) != 1 || snap.Exchanges[0].Outcome != "invalid_reply" {
		t.Fatalf("exchange = %+v", snap.Exchanges)
	}
}

func TestRemoteWriteBatch__LegacyNotBatchedReplyIsInvalidWithoutResend(t *testing.T) {
	widenBatchWindow(t, 20*time.Millisecond)
	d := startBatchTestDaemon(t)
	d.mu.Lock()
	d.useFiles = true
	d.invalidKind = 10
	d.mu.Unlock()
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	type writeOutcome struct {
		index int
		resp  *proto.FxResp
		err   error
	}
	results := make(chan writeOutcome, 2)
	for i := 0; i < 2; i++ {
		go func(i int) {
			resp, err := pwrite(fs, h, []byte("abcd"), int64(i*4))
			results <- writeOutcome{index: i, resp: resp, err: err}
		}(i)
	}
	seen := make(map[int]bool, 2)
	for i := 0; i < 2; i++ {
		select {
		case r := <-results:
			if r.err == nil {
				t.Fatalf("write %d succeeded on legacy not-batched reply: resp=%+v", r.index, r.resp)
			}
			if !strings.Contains(r.err.Error(), "invalid batch response") {
				t.Fatalf("write %d error = %v, want invalid batch response failure", r.index, r.err)
			}
			if seen[r.index] {
				t.Fatalf("duplicate write result for index %d", r.index)
			}
			seen[r.index] = true
		case <-time.After(2 * time.Second):
			t.Fatal("legacy not-batched write did not return")
		}
	}
	if singles := d.countSingles(proto.FxPwrite); singles != 0 {
		t.Fatalf("legacy not-batched reply caused %d single resends", singles)
	}
	d.mu.Lock()
	batches := append([]*proto.BatchReq(nil), d.batches...)
	bytes := string(d.files["/scratch/prepare/a"])
	d.mu.Unlock()
	if len(batches) != 1 || len(batches[0].Items) != 2 {
		t.Fatalf("batch frames = %d, want one with 2 items", len(batches))
	}
	if bytes != "" {
		t.Fatalf("legacy reply wrote %q bytes", bytes)
	}
	snap := fs.WriteObservationSnapshot()
	if len(snap.Exchanges) != 1 || snap.Exchanges[0].Outcome != "invalid_reply" || snap.Exchanges[0].Mode != "batch" {
		t.Fatalf("exchanges = %+v, want one invalid batch reply and no singles", snap.Exchanges)
	}
	d.mu.Lock()
	acceptsBefore := d.accepts
	d.mu.Unlock()
	if _, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/scratch/prepare/a"}); err == nil {
		t.Fatal("later remote access succeeded after legacy not-batched reply")
	}
	if _, err := fs.Do(&proto.FxReq{Op: proto.FxOpen, Path: "/scratch/prepare/a", Flags: uint32(os.O_WRONLY)}); err == nil {
		t.Fatal("later open succeeded after legacy not-batched reply")
	}
	time.Sleep(10 * time.Millisecond)
	d.mu.Lock()
	acceptsAfter := d.accepts
	d.mu.Unlock()
	if acceptsAfter != acceptsBefore {
		t.Fatalf("session reconnected after legacy not-batched reply: accepts %d -> %d", acceptsBefore, acceptsAfter)
	}
}

func TestWriteObservation__PublishOnceAndNeverOverwrite(t *testing.T) {
	d := startBatchTestDaemon(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	fs := testFS(t, d, nil, path)
	h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY|syscall.O_CREAT))
	if _, err := pwrite(fs, h, []byte("abcd"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Do(&proto.FxReq{Op: proto.FxFsync, Handle: h}); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Do(&proto.FxReq{Op: proto.FxClose, Handle: h}); err != nil {
		t.Fatal(err)
	}
	// Reads and other non-write operations must not add exchanges.
	if _, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/scratch/prepare/a"}); err != nil {
		t.Fatal(err)
	}
	if err := fs.PublishWriteObservation(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc WriteObservation
	if err := json.Unmarshal(first, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != 1 || doc.SessionID != "sess-1" {
		t.Fatalf("header = %+v", doc)
	}
	ops := map[string]int{}
	for _, op := range doc.Operations {
		ops[op.Op]++
	}
	if ops["create"] != 1 || ops["write"] != 1 || ops["fsync"] != 1 || ops["close"] != 1 {
		t.Fatalf("operations = %+v", doc.Operations)
	}
	if len(doc.Exchanges) != 4 {
		t.Fatalf("exchanges = %d, want 4: %+v", len(doc.Exchanges), doc.Exchanges)
	}
	for _, ex := range doc.Exchanges {
		if ex.Mode != "single" || ex.Items != 1 || ex.Outcome != "reply" {
			t.Fatalf("exchange = %+v", ex)
		}
		if ex.Op == "write" && ex.PayloadBytes != 4 {
			t.Fatalf("write payload = %d", ex.PayloadBytes)
		}
		if ex.Op != "write" && ex.PayloadBytes != 0 {
			t.Fatalf("non-write payload = %d", ex.PayloadBytes)
		}
	}
	// A second publish must fail and leave the first complete report intact.
	if err := fs.PublishWriteObservation(); err == nil {
		t.Fatal("second publish overwrote an existing report")
	}
	again, _ := os.ReadFile(path)
	if string(again) != string(first) {
		t.Fatal("existing report changed after failed publish")
	}
	// A missing parent reports a diagnostic error without producing a file.
	missing := filepath.Join(dir, "absent", "report.json")
	fs2 := testFS(t, d, nil, missing)
	if err := fs2.PublishWriteObservation(); err == nil {
		t.Fatal("publish into missing parent succeeded")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("missing-parent report exists: %v", err)
	}
	// A relative path is rejected and publishes nothing.
	fs3 := testFS(t, d, nil, "relative-report.json")
	if err := fs3.PublishWriteObservation(); err == nil {
		t.Fatal("relative observation path accepted")
	}
}

func TestRemoteWriteBatch__CrossSessionWritesStaySeparate(t *testing.T) {
	widenBatchWindow(t, 40*time.Millisecond)
	d := startBatchTestDaemon(t)
	fsA := testFS(t, d, []string{"/scratch/prepare"}, "")
	fsB := testFS(t, d, []string{"/scratch/prepare"}, "")
	hA := openForWrite(t, fsA, "/scratch/prepare/a", uint32(os.O_WRONLY))
	hB := openForWrite(t, fsB, "/scratch/prepare/a", uint32(os.O_WRONLY))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, w := range []struct {
		fs *FS
		h  uint64
	}{{fsA, hA}, {fsB, hB}} {
		wg.Add(1)
		go func(fs *FS, h uint64) {
			defer wg.Done()
			<-start
			if _, err := pwrite(fs, h, []byte("abcd"), 0); err != nil {
				t.Errorf("write: %v", err)
			}
		}(w.fs, w.h)
	}
	close(start)
	wg.Wait()
	_, _, batches, _, _ := d.snapshot()
	if batches != 0 {
		t.Fatalf("cross-session batches = %d, want 0", batches)
	}
	for name, fs := range map[string]*FS{"a": fsA, "b": fsB} {
		snap := fs.WriteObservationSnapshot()
		if len(snap.Exchanges) != 1 || snap.Exchanges[0].Mode != "single" || snap.Exchanges[0].Reason == nil || *snap.Exchanges[0].Reason != "singleton" {
			t.Fatalf("session %s exchange = %+v", name, snap.Exchanges)
		}
	}
}

func TestRemoteWriteBatch__RelatedOperationsSealBatch(t *testing.T) {
	cases := []struct {
		name     string
		rel      func(fs *FS, h uint64, p string) error
		op       string
		recorded bool
	}{
		{"same-file read", func(fs *FS, h uint64, p string) error {
			_, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: p})
			return err
		}, "", false},
		{"same-file rename", func(fs *FS, h uint64, p string) error {
			_, err := fs.Do(&proto.FxReq{Op: proto.FxRename, Path: p, Arg: p + ".new"})
			return err
		}, "rename", true},
		{"same-handle close", func(fs *FS, h uint64, p string) error {
			_, err := fs.Do(&proto.FxReq{Op: proto.FxClose, Handle: h})
			return err
		}, "close", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			widenBatchWindow(t, 80*time.Millisecond)
			d := startBatchTestDaemon(t)
			fs := testFS(t, d, []string{"/scratch/prepare"}, "")
			h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
			done := make(chan error, 1)
			go func() {
				_, err := pwrite(fs, h, []byte("abcd"), 0)
				done <- err
			}()
			time.Sleep(8 * time.Millisecond)
			if err := tc.rel(fs, h, "/scratch/prepare/a"); err != nil {
				t.Fatalf("related op: %v", err)
			}
			if err := <-done; err != nil {
				t.Fatalf("write: %v", err)
			}
			_, _, batches, _, _ := d.snapshot()
			if batches != 0 {
				t.Fatalf("batches = %d, want 0", batches)
			}
			snap := fs.WriteObservationSnapshot()
			if tc.recorded {
				if len(snap.Exchanges) != 2 {
					t.Fatalf("exchanges = %+v, want 2", snap.Exchanges)
				}
				if snap.Exchanges[1].Op != tc.op {
					t.Fatalf("second exchange = %+v, want op %s", snap.Exchanges[1], tc.op)
				}
			} else if len(snap.Exchanges) != 1 {
				t.Fatalf("exchanges = %+v, want only the write", snap.Exchanges)
			}
			if snap.Exchanges[0].Op != "write" || snap.Exchanges[0].Reason == nil || *snap.Exchanges[0].Reason != "singleton" {
				t.Fatalf("write exchange = %+v", snap.Exchanges[0])
			}
			_, _, _, reqs, _ := d.snapshot()
			writeAt, relatedAt := -1, -1
			for i, r := range reqs {
				if r.Op == proto.FxPwrite && writeAt < 0 {
					writeAt = i
				}
				if tc.op == "" && r.Op == proto.FxStat && relatedAt < 0 {
					relatedAt = i
				}
			}
			if tc.op == "" && (writeAt < 0 || relatedAt < 0 || writeAt > relatedAt) {
				t.Fatalf("related read passed the write: writeAt=%d readAt=%d", writeAt, relatedAt)
			}
		})
	}
}

func TestRemoteWriteBatch__InvalidTruncatedReplyDropsConnection(t *testing.T) {
	widenBatchWindow(t, 20*time.Millisecond)
	d := startBatchTestDaemon(t)
	d.mu.Lock()
	d.badBatch = true
	d.mu.Unlock()
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	h1 := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	h2 := openForWrite(t, fs, "/scratch/prepare/b", uint32(os.O_WRONLY))
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan error, 2)
	for _, h := range []uint64{h1, h2} {
		wg.Add(1)
		go func(h uint64) {
			defer wg.Done()
			<-start
			_, err := pwrite(fs, h, []byte("abcd"), 0)
			errs <- err
		}(h)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err == nil {
			t.Fatal("write succeeded on truncated batch reply")
		}
	}
	time.Sleep(20 * time.Millisecond)
	snap := fs.WriteObservationSnapshot()
	if len(snap.Exchanges) != 1 || snap.Exchanges[0].Outcome != "invalid_reply" {
		t.Fatalf("exchange = %+v", snap.Exchanges)
	}
}

func TestRemoteWriteBatch__NearDeadlineArrivalIsAccountedOnce(t *testing.T) {
	widenBatchWindow(t, 30*time.Millisecond)
	d := startBatchTestDaemon(t)
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	h1 := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	h2 := openForWrite(t, fs, "/scratch/prepare/b", uint32(os.O_WRONLY))
	errCh := make(chan error, 2)
	go func() {
		_, err := pwrite(fs, h1, []byte("abcd"), 0)
		errCh <- err
	}()
	time.Sleep(26 * time.Millisecond)
	go func() {
		_, err := pwrite(fs, h2, []byte("efgh"), 0)
		errCh <- err
	}()
	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	_, singles, batches, reqs, batchReqs := d.snapshot()
	pwriteCount := 0
	for _, r := range reqs {
		if r.Op == proto.FxPwrite {
			pwriteCount++
		}
	}
	for _, b := range batchReqs {
		pwriteCount += len(b.Items)
	}
	if pwriteCount != 2 {
		t.Fatalf("daemon pwrite count = %d, want 2 (singles=%d batches=%d)", pwriteCount, singles, batches)
	}
	snap := fs.WriteObservationSnapshot()
	if len(snap.Operations) != 2 {
		t.Fatalf("write operations = %d, want 2", len(snap.Operations))
	}
}

func TestWriteObservation__UnsetPathIsOff(t *testing.T) {
	d := startBatchTestDaemon(t)
	fs := NewFS(d.target())
	fs.SetSession("sess")
	defer fs.Close()
	fs.EnableWriteObservation("", "sess-1")
	h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	if _, err := pwrite(fs, h, []byte("abcd"), 0); err != nil {
		t.Fatal(err)
	}
	if err := fs.PublishWriteObservation(); err != nil {
		t.Fatalf("publish with off observation: %v", err)
	}
	snap := fs.WriteObservationSnapshot()
	if len(snap.Operations) != 0 || len(snap.Exchanges) != 0 {
		t.Fatalf("off observation recorded data: %+v", snap)
	}
}

func (d *batchTestDaemon) countSingles(op byte) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.countSinglesLocked(op)
}

func (d *batchTestDaemon) countSinglesLocked(op byte) int {
	n := 0
	for _, r := range d.singles {
		if r.Op == op {
			n++
		}
	}
	return n
}

func (d *batchTestDaemon) countBatches() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.batches)
}

func (d *batchTestDaemon) countHpaths() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.hpaths)
}

func waitForCondition(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	end := time.Now().Add(timeout)
	for time.Now().Before(end) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func waitWriteResult(t *testing.T, ch <-chan error, what string) {
	t.Helper()
	select {
	case err := <-ch:
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s did not return", what)
	}
}

func TestRemoteWriteBatch__OffOrUnsupportedKeepsConcurrentSingles(t *testing.T) {
	cases := []struct {
		name    string
		targets []string
		caps    bool
	}{
		{"disabled", nil, true},
		{"unsupported fallback", []string{"/scratch/prepare"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := startBatchTestDaemon(t)
			release := make(chan struct{})
			d.mu.Lock()
			d.caps = tc.caps
			d.concurrentSingles = true
			d.pauseFirstSingle = true
			d.releaseSingle = release
			d.mu.Unlock()
			fs := testFS(t, d, tc.targets, "")
			h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
			write1 := make(chan error, 1)
			go func() {
				_, err := pwrite(fs, h, []byte("abcd"), 0)
				write1 <- err
			}()
			waitForCondition(t, "first single write frame", time.Second, func() bool {
				return d.countSingles(proto.FxPwrite) == 1
			})
			write2 := make(chan error, 1)
			go func() {
				_, err := pwrite(fs, h, []byte("efgh"), 4)
				write2 <- err
			}()
			arrived := false
			end := time.Now().Add(350 * time.Millisecond)
			for time.Now().Before(end) {
				if d.countSingles(proto.FxPwrite) == 2 {
					arrived = true
					break
				}
				time.Sleep(time.Millisecond)
			}
			close(release)
			if !arrived {
				t.Fatal("second single write was blocked behind an unresolved single write")
			}
			waitWriteResult(t, write1, "first write")
			waitWriteResult(t, write2, "second write")
			if d.countBatches() != 0 {
				t.Fatalf("batches = %d, want 0", d.countBatches())
			}
		})
	}
}

func TestRemoteWriteBatch__ActualTargetOutsideOrMovedStaysSingle(t *testing.T) {
	t.Run("alias resolves outside target", func(t *testing.T) {
		widenBatchWindow(t, 30*time.Millisecond)
		d := startBatchTestDaemon(t)
		d.mu.Lock()
		d.aliases = map[string]string{"/scratch/prepare/link": "/scratch/outside/real"}
		d.mu.Unlock()
		fs := testFS(t, d, []string{"/scratch/prepare"}, "")
		h := openForWrite(t, fs, "/scratch/prepare/link", uint32(os.O_WRONLY))
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				if _, err := pwrite(fs, h, []byte("abcd"), int64(i*4)); err != nil {
					t.Errorf("write %d: %v", i, err)
				}
			}(i)
		}
		wg.Wait()
		if d.countBatches() != 0 {
			t.Fatalf("alias outside target was batched: %d", d.countBatches())
		}
		if d.countSingles(proto.FxPwrite) != 2 {
			t.Fatalf("single writes = %d, want 2", d.countSingles(proto.FxPwrite))
		}
		if d.countHpaths() == 0 {
			t.Fatal("client did not confirm the actual handle path")
		}
	})

	t.Run("handle moved out after open", func(t *testing.T) {
		widenBatchWindow(t, 30*time.Millisecond)
		d := startBatchTestDaemon(t)
		fs := testFS(t, d, []string{"/scratch/prepare"}, "")
		h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
		if _, err := fs.Do(&proto.FxReq{Op: proto.FxRename, Path: "/scratch/prepare/a", Arg: "/scratch/outside/a"}); err != nil {
			t.Fatalf("rename: %v", err)
		}
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				if _, err := pwrite(fs, h, []byte("abcd"), int64(i*4)); err != nil {
					t.Errorf("write %d: %v", i, err)
				}
			}(i)
		}
		wg.Wait()
		if d.countBatches() != 0 {
			t.Fatalf("moved handle was batched: %d", d.countBatches())
		}
		if d.countSingles(proto.FxPwrite) != 2 {
			t.Fatalf("single writes = %d, want 2", d.countSingles(proto.FxPwrite))
		}
		if d.countHpaths() == 0 {
			t.Fatal("client did not re-resolve the moved handle path")
		}
	})
}

func TestRemoteWriteBatch__NamedAliasOperationsWaitForUnresolvedWrite(t *testing.T) {
	cases := []struct {
		name string
		op   byte
		req  *proto.FxReq
	}{
		{"alias stat", proto.FxStat, &proto.FxReq{Op: proto.FxStat, Path: "/other/alias"}},
		{"alias open", proto.FxOpen, &proto.FxReq{Op: proto.FxOpen, Path: "/other/alias", Flags: uint32(os.O_RDONLY)}},
		{"alias rename", proto.FxRename, &proto.FxReq{Op: proto.FxRename, Path: "/other/alias", Arg: "/other/alias.new"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			widenBatchWindow(t, 20*time.Millisecond)
			d := startBatchTestDaemon(t)
			d.mu.Lock()
			d.concurrentSingles = true
			d.batchDelay = 120 * time.Millisecond
			d.mu.Unlock()
			fs := testFS(t, d, []string{"/scratch/prepare"}, "")
			h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
			h2 := openForWrite(t, fs, "/scratch/prepare/c", uint32(os.O_WRONLY))
			writeDone := make(chan error, 2)
			for _, wh := range []uint64{h, h2} {
				go func(wh uint64) {
					_, err := pwrite(fs, wh, []byte("abcd"), 0)
					writeDone <- err
				}(wh)
			}
			waitForCondition(t, "batch frame", time.Second, func() bool { return d.countBatches() >= 1 })
			base := d.countSingles(tc.op)
			opDone := make(chan error, 1)
			go func() {
				req := *tc.req
				_, err := fs.Do(&req)
				opDone <- err
			}()
			time.Sleep(30 * time.Millisecond)
			if got := d.countSingles(tc.op); got != base {
				t.Fatalf("named alias op was sent (%d frames) while the earlier write was unresolved", got-base)
			}
			waitWriteResult(t, writeDone, "write")
			waitWriteResult(t, writeDone, "write")
			waitWriteResult(t, opDone, "named op")
			if got := d.countSingles(tc.op); got != base+1 {
				t.Fatalf("named alias op frames = %d, want %d", got, base+1)
			}
		})
	}
}

func TestRemoteWriteBatch__WaitingFallbackWriteKeepsAcceptedOrder(t *testing.T) {
	widenBatchWindow(t, 60*time.Millisecond)
	d := startBatchTestDaemon(t)
	d.mu.Lock()
	d.concurrentSingles = true
	d.batchDelay = 90 * time.Millisecond
	d.mu.Unlock()
	for iter := 0; iter < 10; iter++ {
		fs := testFS(t, d, []string{"/scratch/prepare"}, "")
		h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
		w2Entered := make(chan struct{}, 1)
		fs.SetDebug(func(req proto.FxReq) {
			if req.Op == proto.FxPwrite && req.Offset == 8 {
				select {
				case w2Entered <- struct{}{}:
				default:
				}
			}
		})
		d.mu.Lock()
		baseSingles := len(d.singles)
		baseBatches := len(d.batches)
		d.mu.Unlock()
		w1 := make(chan error, 2)
		for i := 0; i < 2; i++ {
			go func(i int) {
				_, err := pwrite(fs, h, []byte("aaaa"), int64(i*4))
				w1 <- err
			}(i)
		}
		waitForCondition(t, fmt.Sprintf("first batch frame (iteration %d)", iter), time.Second, func() bool {
			return d.countBatches() > baseBatches
		})
		w2 := make(chan error, 1)
		go func() {
			_, err := pwrite(fs, h, []byte("bbbb"), 8)
			w2 <- err
		}()
		select {
		case <-w2Entered:
		case <-time.After(time.Second):
			t.Fatalf("iteration %d: fallback write never entered the client", iter)
		}
		time.Sleep(5 * time.Millisecond)
		const syncCount = 8
		syncDone := make(chan error, syncCount)
		for i := 0; i < syncCount; i++ {
			go func() {
				_, err := fs.Do(&proto.FxReq{Op: proto.FxFsync, Handle: h})
				syncDone <- err
			}()
		}
		waitWriteResult(t, w1, "first write")
		waitWriteResult(t, w1, "first write")
		waitWriteResult(t, w2, "fallback write")
		for i := 0; i < syncCount; i++ {
			waitWriteResult(t, syncDone, "sync")
		}
		d.mu.Lock()
		pwriteAt, syncAt := -1, -1
		for i := baseSingles; i < len(d.singles); i++ {
			r := d.singles[i]
			if r.Op == proto.FxPwrite && r.Offset == 8 && pwriteAt < 0 {
				pwriteAt = i
			}
			if r.Op == proto.FxFsync && syncAt < 0 {
				syncAt = i
			}
		}
		d.mu.Unlock()
		if pwriteAt < 0 || syncAt < 0 || pwriteAt > syncAt {
			t.Fatalf("iteration %d: fallback write and later sync order pwrite=%d sync=%d", iter, pwriteAt, syncAt)
		}
	}
}

func TestRemoteWriteBatch__FullByteItemSealsImmediately(t *testing.T) {
	widenBatchWindow(t, 250*time.Millisecond)
	d := startBatchTestDaemon(t)
	seen := make(chan struct{}, 1)
	d.mu.Lock()
	d.pwriteHook = func(req *proto.FxReq) *proto.FxResp {
		select {
		case seen <- struct{}{}:
		default:
		}
		return &proto.FxResp{ID: req.ID, Kind: proto.KOk, Count: uint32(len(req.Data))}
	}
	d.mu.Unlock()
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	done := make(chan error, 1)
	go func() {
		_, err := pwrite(fs, h, make([]byte, batchMaxBytes), 0)
		done <- err
	}()
	select {
	case <-seen:
	case <-time.After(100 * time.Millisecond):
		<-done
		t.Fatal("full-byte first item waited for the collection window instead of sealing immediately")
	}
	waitWriteResult(t, done, "full-byte write")
	if d.countBatches() != 0 || d.countSingles(proto.FxPwrite) != 1 {
		t.Fatalf("full-byte item batches=%d singles=%d, want single immediately", d.countBatches(), d.countSingles(proto.FxPwrite))
	}
}

func TestRemoteWriteBatch__DeadlineSealsEvenWithoutTimerCallback(t *testing.T) {
	widenBatchWindow(t, 100*time.Millisecond)
	d := startBatchTestDaemon(t)
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	h1 := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	h2 := openForWrite(t, fs, "/scratch/prepare/b", uint32(os.O_WRONLY))
	w1 := make(chan error, 1)
	go func() {
		_, err := pwrite(fs, h1, []byte("aaaa"), 0)
		w1 <- err
	}()
	var b *batchRun
	waitForCondition(t, "collecting batch", time.Second, func() bool {
		fs.mu.Lock()
		b = fs.batch
		fs.mu.Unlock()
		return b != nil && len(b.items) == 1
	})
	b.timer.Stop()
	time.Sleep(130 * time.Millisecond)
	w2 := make(chan error, 1)
	go func() {
		_, err := pwrite(fs, h2, []byte("bbbb"), 0)
		w2 <- err
	}()
	time.Sleep(50 * time.Millisecond)
	fs.mu.Lock()
	if cur := fs.batch; cur != nil && !cur.sealed {
		fs.sealBatchLocked(cur)
	}
	fs.mu.Unlock()
	waitWriteResult(t, w1, "first write")
	waitWriteResult(t, w2, "late arrival")
	if d.countBatches() != 0 {
		t.Fatalf("late arrival joined an expired batch: %d", d.countBatches())
	}
	if d.countSingles(proto.FxPwrite) != 2 {
		t.Fatalf("single writes = %d, want 2", d.countSingles(proto.FxPwrite))
	}
}

func TestRemoteWriteBatch__InvalidItemResultsFailSessionUntilNewSession(t *testing.T) {
	cases := []struct {
		name  string
		apply func(*batchTestDaemon, bool)
	}{
		{"count beyond request length", func(d *batchTestDaemon, on bool) { d.badCount = on }},
		{"missing item result", func(d *batchTestDaemon, on bool) { d.dropItem = on }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			widenBatchWindow(t, 20*time.Millisecond)
			d := startBatchTestDaemon(t)
			d.mu.Lock()
			tc.apply(d, true)
			d.mu.Unlock()
			fs := testFS(t, d, []string{"/scratch/prepare"}, "")
			h1 := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
			h2 := openForWrite(t, fs, "/scratch/prepare/b", uint32(os.O_WRONLY))
			errCh := make(chan error, 2)
			for _, h := range []uint64{h1, h2} {
				go func(h uint64) {
					_, err := pwrite(fs, h, []byte("abcd"), 0)
					errCh <- err
				}(h)
			}
			for i := 0; i < 2; i++ {
				select {
				case err := <-errCh:
					if err == nil {
						t.Fatal("write succeeded despite an invalid item result")
					}
				case <-time.After(2 * time.Second):
					t.Fatal("invalid batch write did not return")
				}
			}
			snap := fs.WriteObservationSnapshot()
			if len(snap.Exchanges) != 1 || snap.Exchanges[0].Outcome != "invalid_reply" {
				t.Fatalf("exchanges = %+v", snap.Exchanges)
			}
			d.mu.Lock()
			acceptsBefore := d.accepts
			d.mu.Unlock()
			if _, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/scratch/prepare/a"}); err == nil {
				t.Fatal("later remote access succeeded after an invalid batch reply")
			}
			if _, err := fs.Do(&proto.FxReq{Op: proto.FxOpen, Path: "/scratch/prepare/a", Flags: uint32(os.O_WRONLY)}); err == nil {
				t.Fatal("later open succeeded after an invalid batch reply")
			}
			time.Sleep(10 * time.Millisecond)
			d.mu.Lock()
			acceptsAfter := d.accepts
			tc.apply(d, false)
			d.mu.Unlock()
			if acceptsAfter != acceptsBefore {
				t.Fatalf("session reconnected after invalid batch reply: accepts %d -> %d", acceptsBefore, acceptsAfter)
			}
			fs2 := testFS(t, d, []string{"/scratch/prepare"}, "")
			h := openForWrite(t, fs2, "/scratch/prepare/a", uint32(os.O_WRONLY))
			if _, err := pwrite(fs2, h, []byte("abcd"), 0); err != nil {
				t.Fatalf("explicit new session write: %v", err)
			}
		})
	}
}

func TestWriteObservation__SendTimeRecordedAfterSendLock(t *testing.T) {
	t.Run("single send", func(t *testing.T) {
		d := startBatchTestDaemon(t)
		fs := testFS(t, d, nil, "")
		h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
		entered := make(chan struct{}, 4)
		fs.SetDebug(func(req proto.FxReq) {
			if req.Op == proto.FxPwrite {
				select {
				case entered <- struct{}{}:
				default:
				}
			}
		})
		fs.wmu.Lock()
		done := make(chan error, 1)
		go func() {
			_, err := pwrite(fs, h, []byte("abcd"), 0)
			done <- err
		}()
		select {
		case <-entered:
		case <-time.After(time.Second):
			fs.wmu.Unlock()
			t.Fatal("write did not reach the send lock")
		}
		time.Sleep(10 * time.Millisecond)
		holdAt := fs.obsNow()
		time.Sleep(25 * time.Millisecond)
		fs.wmu.Unlock()
		waitWriteResult(t, done, "write")
		snap := fs.WriteObservationSnapshot()
		if len(snap.Exchanges) != 1 || snap.Exchanges[0].Mode != "single" {
			t.Fatalf("exchanges = %+v", snap.Exchanges)
		}
		if snap.Exchanges[0].SendMS < holdAt {
			t.Fatalf("single send_ms=%d recorded before send lock release window %d", snap.Exchanges[0].SendMS, holdAt)
		}
	})

	t.Run("batch send", func(t *testing.T) {
		widenBatchWindow(t, 40*time.Millisecond)
		d := startBatchTestDaemon(t)
		fs := testFS(t, d, []string{"/scratch/prepare"}, "")
		h1 := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
		h2 := openForWrite(t, fs, "/scratch/prepare/b", uint32(os.O_WRONLY))
		if _, err := pwrite(fs, h1, []byte("aaaa"), 0); err != nil {
			t.Fatal(err)
		}
		if _, err := pwrite(fs, h2, []byte("bbbb"), 0); err != nil {
			t.Fatal(err)
		}
		base := len(fs.WriteObservationSnapshot().Exchanges)
		fs.wmu.Lock()
		done := make(chan error, 2)
		go func() {
			_, err := pwrite(fs, h1, []byte("cccc"), 4)
			done <- err
		}()
		go func() {
			_, err := pwrite(fs, h2, []byte("dddd"), 4)
			done <- err
		}()
		time.Sleep(70 * time.Millisecond)
		holdAt := fs.obsNow()
		time.Sleep(25 * time.Millisecond)
		fs.wmu.Unlock()
		for i := 0; i < 2; i++ {
			waitWriteResult(t, done, "batch write")
		}
		snap := fs.WriteObservationSnapshot()
		found := false
		for _, ex := range snap.Exchanges[base:] {
			if ex.Mode == "batch" {
				found = true
				if ex.SendMS < holdAt {
					t.Fatalf("batch send_ms=%d recorded before send lock release window %d", ex.SendMS, holdAt)
				}
			}
		}
		if !found {
			t.Fatalf("no batch exchange after baseline %d: %+v", base, snap.Exchanges)
		}
	})
}

func TestRemoteWriteBatch__MovedBatchItemFailsWithoutSingleResend(t *testing.T) {
	t.Run("move at daemon batch boundary", func(t *testing.T) {
		widenBatchWindow(t, 30*time.Millisecond)
		d := startBatchTestDaemon(t)
		d.mu.Lock()
		d.useFiles = true
		d.mu.Unlock()
		fs := testFS(t, d, []string{"/scratch/prepare"}, "")
		h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
		d.mu.Lock()
		d.moveBeforeBatch = map[uint64]string{h: "/scratch/outside/moved"}
		d.mu.Unlock()
		data := []string{"abcd", "efgh"}
		errs := make(chan error, 2)
		for i := 0; i < 2; i++ {
			go func(i int) {
				_, err := pwrite(fs, h, []byte(data[i]), int64(i*4))
				if err == nil {
					err = fmt.Errorf("write %d succeeded", i)
				}
				errs <- err
			}(i)
		}
		for i := 0; i < 2; i++ {
			if err := <-errs; !errors.Is(err, syscall.EACCES) {
				t.Fatalf("write error = %v, want EACCES", err)
			}
		}
		d.mu.Lock()
		executed, rejected := d.batchExecuted, d.batchRejected
		bytes := string(d.files["/scratch/outside/moved"])
		d.mu.Unlock()
		if executed != 0 || rejected != 2 {
			t.Fatalf("daemon executed moved items: executed=%d rejected=%d, want 0/2", executed, rejected)
		}
		if singles := d.countSingles(proto.FxPwrite); singles != 0 {
			t.Fatalf("sent items were replayed as %d single writes", singles)
		}
		if bytes != "" {
			t.Fatalf("moved file was written: %q", bytes)
		}
		snap := fs.WriteObservationSnapshot()
		if len(snap.Exchanges) != 1 || snap.Exchanges[0].Mode != "batch" || snap.Exchanges[0].Items != 2 || snap.Exchanges[0].Outcome != "reply" {
			t.Fatalf("exchanges = %+v, want one replied batch exchange and no singles", snap.Exchanges)
		}
	})

	t.Run("one moved item preserves earlier result", func(t *testing.T) {
		widenBatchWindow(t, 30*time.Millisecond)
		d := startBatchTestDaemon(t)
		d.mu.Lock()
		d.useFiles = true
		d.mu.Unlock()
		fs := testFS(t, d, []string{"/scratch/prepare"}, "")
		h1 := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
		h2 := openForWrite(t, fs, "/scratch/prepare/b", uint32(os.O_WRONLY))
		d.mu.Lock()
		d.moveBeforeBatch = map[uint64]string{h2: "/scratch/outside/moved"}
		d.mu.Unlock()
		type result struct {
			resp *proto.FxResp
			err  error
		}
		firstCh := make(chan result, 1)
		secondCh := make(chan result, 1)
		go func() {
			resp, err := pwrite(fs, h1, []byte("abcd"), 0)
			firstCh <- result{resp, err}
		}()
		go func() {
			resp, err := pwrite(fs, h2, []byte("efgh"), 0)
			secondCh <- result{resp, err}
		}()
		got := []result{<-firstCh, <-secondCh}
		if got[0].err != nil || got[0].resp == nil || got[0].resp.Kind != proto.KOk || got[0].resp.Count != 4 {
			t.Fatalf("first item result = %+v err=%v, want KOk count 4", got[0].resp, got[0].err)
		}
		if !errors.Is(got[1].err, syscall.EACCES) || got[1].resp == nil || got[1].resp.Kind != proto.KErr {
			t.Fatalf("moved item result = %+v err=%v, want KErr EACCES", got[1].resp, got[1].err)
		}
		d.mu.Lock()
		executed, rejected := d.batchExecuted, d.batchRejected
		first, moved := string(d.files["/scratch/prepare/a"]), string(d.files["/scratch/outside/moved"])
		d.mu.Unlock()
		if executed != 1 || rejected != 1 {
			t.Fatalf("per-item batch execution = %d executed / %d rejected, want 1/1", executed, rejected)
		}
		if singles := d.countSingles(proto.FxPwrite); singles != 0 {
			t.Fatalf("per-item results caused %d single replays", singles)
		}
		if first != "abcd" || moved != "" {
			t.Fatalf("files after partial batch = %q / %q, want abcd / empty", first, moved)
		}
	})

	t.Run("in-target daemon executes batch", func(t *testing.T) {
		widenBatchWindow(t, 30*time.Millisecond)
		d := startBatchTestDaemon(t)
		d.mu.Lock()
		d.useFiles = true
		d.mu.Unlock()
		fs := testFS(t, d, []string{"/scratch/prepare"}, "")
		h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
		data := []string{"abcd", "efgh"}
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				if _, err := pwrite(fs, h, []byte(data[i]), int64(i*4)); err != nil {
					t.Errorf("write %d: %v", i, err)
				}
			}(i)
		}
		wg.Wait()
		d.mu.Lock()
		executed, rejected := d.batchExecuted, d.batchRejected
		bytes := string(d.files["/scratch/prepare/a"])
		d.mu.Unlock()
		if executed != 2 || rejected != 0 || d.countSingles(proto.FxPwrite) != 0 {
			t.Fatalf("in-target batch executed=%d rejected=%d single writes=%d, want 2/0/0", executed, rejected, d.countSingles(proto.FxPwrite))
		}
		if bytes != "abcdefgh" {
			t.Fatalf("in-target batch bytes = %q, want abcdefgh", bytes)
		}
	})
}

func TestRemoteWriteBatch__TwoFileWritesShareOneBatchRoundTrip(t *testing.T) {
	type frameCounts struct {
		caps, opens, opensWithProof, singleWrites, batches, batchItems, batchExecuted, batchRejected int
		first, second                                                                                string
		c1, c2                                                                                       uint32
		exchanges                                                                                    []WriteExchange
	}
	run := func(enable bool) frameCounts {
		widenBatchWindow(t, 30*time.Millisecond)
		d := startBatchTestDaemon(t)
		d.mu.Lock()
		d.useFiles = true
		d.mu.Unlock()
		var targets []string
		if enable {
			targets = []string{"/scratch/prepare"}
		}
		fs := testFS(t, d, targets, "")
		h1 := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
		h2 := openForWrite(t, fs, "/scratch/prepare/b", uint32(os.O_WRONLY))
		var wg sync.WaitGroup
		counts := make([]uint32, 2)
		for i, item := range []struct {
			h    uint64
			data string
		}{{h1, "abcd"}, {h2, "efgh"}} {
			wg.Add(1)
			go func(i int, h uint64, data string) {
				defer wg.Done()
				r, err := pwrite(fs, h, []byte(data), 0)
				if err != nil {
					t.Errorf("write %d: %v", i, err)
					return
				}
				counts[i] = r.Count
			}(i, item.h, item.data)
		}
		wg.Wait()
		d.mu.Lock()
		out := frameCounts{
			caps:           d.capFrames,
			opens:          d.countSinglesLocked(proto.FxOpen),
			opensWithProof: len(d.hpaths),
			singleWrites:   d.countSinglesLocked(proto.FxPwrite),
			batches:        len(d.batches),
			batchExecuted:  d.batchExecuted,
			batchRejected:  d.batchRejected,
			first:          string(d.files["/scratch/prepare/a"]),
			second:         string(d.files["/scratch/prepare/b"]),
			c1:             counts[0],
			c2:             counts[1],
		}
		for _, b := range d.batches {
			out.batchItems += len(b.Items)
		}
		d.mu.Unlock()
		out.exchanges = fs.WriteObservationSnapshot().Exchanges
		return out
	}

	base := run(false)
	if base.caps != 0 || base.opens != 2 || base.opensWithProof != 0 || base.singleWrites != 2 || base.batches != 0 || base.batchExecuted != 0 ||
		base.first != "abcd" || base.second != "efgh" || base.c1 != 4 || base.c2 != 4 {
		t.Fatalf("baseline frames %+v", base)
	}
	// The two writes share one batch frame, but batching also adds the capability
	// handshake and one open-time path confirmation per admitted open; count those
	// control frames rather than excluding them from the comparison.
	if len(base.exchanges) != 2 || base.exchanges[0].Mode != "single" || base.exchanges[1].Mode != "single" {
		t.Fatalf("baseline exchanges = %+v, want two singles", base.exchanges)
	}
	batched := run(true)
	if batched.caps != 1 || batched.opens != 2 || batched.opensWithProof != 2 || batched.singleWrites != 0 || batched.batches != 1 || batched.batchItems != 2 ||
		batched.batchExecuted != 2 || batched.batchRejected != 0 || batched.first != "abcd" || batched.second != "efgh" || batched.c1 != 4 || batched.c2 != 4 {
		t.Fatalf("batched frames %+v", batched)
	}
	if len(batched.exchanges) != 1 || batched.exchanges[0].Mode != "batch" || batched.exchanges[0].Items != 2 ||
		batched.exchanges[0].PayloadBytes != 8 || batched.exchanges[0].Outcome != "reply" || batched.exchanges[0].Reason != nil {
		t.Fatalf("batched exchanges = %+v, want one 2-item batch exchange", batched.exchanges)
	}
	t.Logf("baseline: handshakes=%d opens=%d pathConfirms=%d singleWriteFrames=%d batchFrames=%d writeExchanges=%d bytes=%q/%q counts=%d/%d; batched: handshakes=%d opens=%d pathConfirms=%d singleWriteFrames=%d batchFrames=%d batchItems=%d writeExchanges=%d bytes=%q/%q counts=%d/%d",
		base.caps, base.opens, base.opensWithProof, base.singleWrites, base.batches, len(base.exchanges), base.first, base.second, base.c1, base.c2,
		batched.caps, batched.opens, batched.opensWithProof, batched.singleWrites, batched.batches, batched.batchItems, len(batched.exchanges), batched.first, batched.second, batched.c1, batched.c2)
}

func TestRemoteWriteBatch__SentBatchDisconnectTerminatesSession(t *testing.T) {
	widenBatchWindow(t, 20*time.Millisecond)
	d := startBatchTestDaemon(t)
	d.mu.Lock()
	d.useFiles = true
	d.dropAfterExecute = true
	d.batchDelay = 10 * time.Millisecond
	d.mu.Unlock()
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	h1 := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	h2 := openForWrite(t, fs, "/scratch/prepare/b", uint32(os.O_WRONLY))
	errCh := make(chan error, 2)
	for _, item := range []struct {
		h uint64
		d string
	}{{h1, "abcd"}, {h2, "efgh"}} {
		go func(h uint64, data string) {
			_, err := pwrite(fs, h, []byte(data), 0)
			errCh <- err
		}(item.h, item.d)
	}
	for i := 0; i < 2; i++ {
		select {
		case err := <-errCh:
			if err == nil {
				t.Fatal("write succeeded after a sent batch lost its reply")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("disconnect write did not return")
		}
	}
	if d.countBatches() != 1 {
		t.Fatalf("batches = %d, want 1 (no replay)", d.countBatches())
	}
	snap := fs.WriteObservationSnapshot()
	if len(snap.Exchanges) != 1 || snap.Exchanges[0].Outcome != "no_reply" {
		t.Fatalf("exchanges = %+v", snap.Exchanges)
	}
	d.mu.Lock()
	acceptsBefore := d.accepts
	d.mu.Unlock()
	if _, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/scratch/prepare/a"}); err == nil {
		t.Fatal("later remote access succeeded after a sent batch lost its reply")
	}
	time.Sleep(10 * time.Millisecond)
	d.mu.Lock()
	acceptsAfter := d.accepts
	if string(d.files["/scratch/prepare/a"]) != "abcd" || string(d.files["/scratch/prepare/b"]) != "efgh" {
		t.Fatalf("daemon bytes after executed batch = %q/%q", d.files["/scratch/prepare/a"], d.files["/scratch/prepare/b"])
	}
	d.dropAfterExecute = false
	d.mu.Unlock()
	if acceptsAfter != acceptsBefore {
		t.Fatalf("session reconnected after sent batch disconnect: accepts %d -> %d", acceptsBefore, acceptsAfter)
	}
	fs2 := testFS(t, d, []string{"/scratch/prepare"}, "")
	got, _, err := fs2.ReadFile("/scratch/prepare/a")
	if err != nil || string(got) != "abcd" {
		t.Fatalf("new session read = %q, %v, want abcd", got, err)
	}
	got, _, err = fs2.ReadFile("/scratch/prepare/b")
	if err != nil || string(got) != "efgh" {
		t.Fatalf("new session read b = %q, %v, want efgh", got, err)
	}
}

func TestRemoteWriteBatch__UnsupportedPeerSettlesCapabilityOnce(t *testing.T) {
	d := startBatchTestDaemon(t)
	d.mu.Lock()
	d.caps = false
	d.mu.Unlock()
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	start := time.Now()
	if _, err := pwrite(fs, h, []byte("abcd"), 0); err != nil {
		t.Fatal(err)
	}
	first := time.Since(start)
	start = time.Now()
	if _, err := pwrite(fs, h, []byte("efgh"), 4); err != nil {
		t.Fatal(err)
	}
	second := time.Since(start)
	if first < 35*time.Millisecond {
		t.Fatalf("first unsupported write did not wait for capability: %v", first)
	}
	if second > 25*time.Millisecond {
		t.Fatalf("later unsupported write repeated capability wait: %v (first %v)", second, first)
	}
	if d.countBatches() != 0 || d.countSingles(proto.FxPwrite) != 2 {
		t.Fatalf("batches=%d single writes=%d, want 0/2", d.countBatches(), d.countSingles(proto.FxPwrite))
	}
	d.mu.Lock()
	capFrames := d.capFrames
	d.mu.Unlock()
	if capFrames != 1 {
		t.Fatalf("capability frames = %d, want 1", capFrames)
	}
	snap := fs.WriteObservationSnapshot()
	if len(snap.Exchanges) != 2 {
		t.Fatalf("exchanges = %d, want 2", len(snap.Exchanges))
	}
	for _, ex := range snap.Exchanges {
		if ex.Reason == nil || *ex.Reason != "unsupported" {
			t.Fatalf("exchange = %+v", ex)
		}
	}
}

func TestRemoteWriteBatch__PendingUnsentBatchDisconnectAllowsReconnect(t *testing.T) {
	widenBatchWindow(t, 20*time.Millisecond)
	d := startBatchTestDaemon(t)
	d.mu.Lock()
	d.useFiles = true
	d.mu.Unlock()
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	h1 := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	h2 := openForWrite(t, fs, "/scratch/prepare/b", uint32(os.O_WRONLY))
	fs.wmu.Lock()
	errCh := make(chan error, 2)
	for _, item := range []struct {
		h uint64
		d string
	}{{h1, "abcd"}, {h2, "efgh"}} {
		go func(h uint64, data string) {
			_, err := pwrite(fs, h, []byte(data), 0)
			errCh <- err
		}(item.h, item.d)
	}
	waitForCondition(t, "registered but unsent batch", time.Second, func() bool {
		fs.mu.Lock()
		n := len(fs.batches)
		fs.mu.Unlock()
		return n > 0
	})
	d.closeConnections()
	waitForCondition(t, "client notices the closed connection", time.Second, func() bool {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		return fs.conn == nil
	})
	fs.wmu.Unlock()
	for i := 0; i < 2; i++ {
		select {
		case err := <-errCh:
			if err == nil {
				t.Fatal("unsent batch write succeeded after disconnect")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("unsent batch write did not return")
		}
	}
	if d.countBatches() != 0 {
		t.Fatalf("unsent batch reached the daemon: %d", d.countBatches())
	}
	d.mu.Lock()
	bytesA, bytesB := string(d.files["/scratch/prepare/a"]), string(d.files["/scratch/prepare/b"])
	d.mu.Unlock()
	if bytesA != "" || bytesB != "" {
		t.Fatalf("unsent batch had side effects: %q/%q", bytesA, bytesB)
	}
	if _, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/scratch/prepare/a"}); err != nil {
		t.Fatalf("later access after unsent batch disconnect failed: %v", err)
	}
	d.mu.Lock()
	accepts := d.accepts
	d.mu.Unlock()
	if accepts < 2 {
		t.Fatalf("session did not reconnect after unsent batch disconnect: accepts=%d", accepts)
	}
}

func TestRemoteWriteBatch__PendingUnsentDropDoesNotTerminateSession(t *testing.T) {
	d := startBatchTestDaemon(t)
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	if _, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/scratch/prepare/a"}); err != nil {
		t.Fatal(err)
	}
	fs.mu.Lock()
	conn, gen := fs.conn, fs.gen
	b := &batchRun{conn: conn, gen: gen, done: make(chan struct{}), abort: make(chan struct{}), resp: make(chan struct{})}
	fs.batches = map[uint32]*batchRun{1: b}
	fs.mu.Unlock()
	fs.dropConn(conn, gen, errors.New("test disconnect"))
	fs.mu.Lock()
	sessionErr, remaining := fs.sessionErr, len(fs.batches)
	fs.mu.Unlock()
	select {
	case <-b.abort:
	default:
		t.Fatal("registered unsent batch was not aborted")
	}
	if remaining != 0 {
		t.Fatalf("registered unsent batch stayed in the table: %d", remaining)
	}
	if sessionErr != nil {
		t.Fatalf("unsent batch terminated session: %v", sessionErr)
	}
	if _, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/scratch/prepare/a"}); err != nil {
		t.Fatalf("later access after unsent drop failed: %v", err)
	}
}
