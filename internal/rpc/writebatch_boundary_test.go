package rpc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"rsbx/internal/proto"
)

func TestPathUnderTargets__MatchesWholePathSegmentsOnly(t *testing.T) {
	cases := []struct {
		name    string
		path    string
		targets []string
		want    bool
	}{
		{"target itself", "/scratch/prepare", []string{"/scratch/prepare"}, true},
		{"target itself with trailing slash", "/scratch/prepare/", []string{"/scratch/prepare"}, true},
		{"target with trailing slash and child", "/scratch/prepare/a", []string{"/scratch/prepare/"}, true},
		{"direct child", "/scratch/prepare/a", []string{"/scratch/prepare"}, true},
		{"two-level descendant", "/scratch/prepare/sub/a", []string{"/scratch/prepare"}, true},
		{"deep descendant", "/scratch/prepare/sub/deeper/a", []string{"/scratch/prepare"}, true},
		{"dot inside target", "/scratch/prepare/./a", []string{"/scratch/prepare"}, true},
		{"dotdot staying inside target", "/scratch/prepare/sub/../a", []string{"/scratch/prepare"}, true},
		{"lookalike sibling", "/scratch/prepare-extra", []string{"/scratch/prepare"}, false},
		{"lookalike child", "/scratch/prepare-extra/a", []string{"/scratch/prepare"}, false},
		{"lookalike deeper child", "/scratch/prepare-extra/sub/a", []string{"/scratch/prepare"}, false},
		{"lookalike without separator", "/scratch/preparex", []string{"/scratch/prepare"}, false},
		{"lookalike without separator child", "/scratch/preparex/a", []string{"/scratch/prepare"}, false},
		{"dotdot escaping to lookalike", "/scratch/prepare/../prepare-extra", []string{"/scratch/prepare"}, false},
		{"dotdot escaping to lookalike child", "/scratch/prepare/../prepare-extra/a", []string{"/scratch/prepare"}, false},
		{"parent of target", "/scratch", []string{"/scratch/prepare"}, false},
		{"root is outside a named target", "/", []string{"/scratch/prepare"}, false},
		{"short prefix", "/scratch/pre", []string{"/scratch/prepare"}, false},
		{"relative path", "scratch/prepare/a", []string{"/scratch/prepare"}, false},
		{"empty path", "", []string{"/scratch/prepare"}, false},
		{"matching second target", "/work/prepare/a", []string{"/scratch/prepare", "/work/prepare"}, true},
		{"sibling of second target", "/work/prepare-old/a", []string{"/scratch/prepare", "/work/prepare"}, false},
		{"no targets", "/scratch/prepare/a", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := pathUnderTargets(tc.path, tc.targets); got != tc.want {
				t.Fatalf("pathUnderTargets(%q, %q) = %v, want %v", tc.path, tc.targets, got, tc.want)
			}
		})
	}
}

func TestRemoteWriteBatch__LookalikePrefixWritesStaySingle(t *testing.T) {
	widenBatchWindow(t, 30*time.Millisecond)
	d := startBatchTestDaemon(t)
	d.mu.Lock()
	d.useFiles = true
	d.mu.Unlock()
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	paths := []string{"/scratch/prepare-extra", "/scratch/prepare-extra/a", "/scratch/preparex/a"}
	handles := make([]uint64, len(paths))
	for i, p := range paths {
		handles[i] = openForWrite(t, fs, p, uint32(os.O_WRONLY))
	}
	var wg sync.WaitGroup
	for i, h := range handles {
		wg.Add(1)
		go func(i int, h uint64) {
			defer wg.Done()
			if _, err := pwrite(fs, h, []byte("x"), 0); err != nil {
				t.Errorf("write %s: %v", paths[i], err)
			}
		}(i, h)
	}
	wg.Wait()
	_, _, batches, _, _ := d.snapshot()
	if batches != 0 {
		t.Fatalf("lookalike prefix writes formed %d batches, want 0", batches)
	}
	snap := fs.WriteObservationSnapshot()
	if len(snap.Exchanges) != len(paths) {
		t.Fatalf("exchanges = %+v, want %d single exchanges", snap.Exchanges, len(paths))
	}
	for _, ex := range snap.Exchanges {
		if ex.Mode != "single" || ex.Op != "write" || ex.Items != 1 || ex.PayloadBytes != 1 || ex.Outcome != "reply" {
			t.Fatalf("exchange = %+v, want a single write reply", ex)
		}
		if ex.Reason == nil || *ex.Reason != "ineligible" {
			t.Fatalf("exchange = %+v, want reason ineligible", ex)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, p := range paths {
		if got := string(d.files[p]); got != "x" {
			t.Fatalf("remote file %s = %q, want %q", p, got, "x")
		}
	}
}

func TestRemoteWriteBatch__OneByteWritesShareBatch(t *testing.T) {
	widenBatchWindow(t, 5*time.Second)
	d := startBatchTestDaemon(t)
	d.mu.Lock()
	d.useFiles = true
	d.mu.Unlock()
	fs := testFS(t, d, []string{"/scratch/prepare"}, "")
	h1 := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_WRONLY))
	h2 := openForWrite(t, fs, "/scratch/prepare/b", uint32(os.O_WRONLY))
	var wg sync.WaitGroup
	defer func() {
		fs.mu.Lock()
		if b := fs.batch; b != nil && !b.sealed {
			fs.sealBatchLocked(b)
		}
		fs.mu.Unlock()
		wg.Wait()
	}()
	writeOneByte := func(h uint64, data string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := pwrite(fs, h, []byte(data), 0)
			if err != nil {
				t.Errorf("one-byte write: %v", err)
				return
			}
			if resp.Count != 1 {
				t.Errorf("one-byte write count = %d, want 1", resp.Count)
			}
		}()
	}
	writeOneByte(h1, "a")
	waitForCondition(t, "first one-byte write collecting", time.Second, func() bool {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		b := fs.batch
		if b == nil || b.sealed || len(b.items) != 1 || b.items[0].req.Handle != h1 {
			return false
		}
		if b.timer != nil {
			b.timer.Stop()
		}
		b.deadline = time.Now().Add(time.Minute)
		return true
	})
	writeOneByte(h2, "b")
	waitForCondition(t, "second one-byte write joined batch", time.Second, func() bool {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		b := fs.batch
		if b == nil || len(b.items) != 2 {
			return false
		}
		if !b.sealed {
			fs.sealBatchLocked(b)
		}
		return true
	})
	wg.Wait()
	_, _, batches, _, batchReqs := d.snapshot()
	if batches != 1 {
		t.Fatalf("batches = %d, want one batch with 2 one-byte writes", batches)
	}
	if len(batchReqs) != 1 || len(batchReqs[0].Items) != 2 {
		t.Fatalf("batch requests = %d, want one request with 2 one-byte writes", len(batchReqs))
	}
	d.mu.Lock()
	first, second := string(d.files["/scratch/prepare/a"]), string(d.files["/scratch/prepare/b"])
	d.mu.Unlock()
	if first != "a" || second != "b" {
		t.Fatalf("remote files = %q/%q, want a/b", first, second)
	}
	snap := fs.WriteObservationSnapshot()
	if len(snap.Exchanges) != 1 || snap.Exchanges[0].Mode != "batch" || snap.Exchanges[0].Items != 2 ||
		snap.Exchanges[0].PayloadBytes != 2 || snap.Exchanges[0].Outcome != "reply" || snap.Exchanges[0].Reason != nil {
		t.Fatalf("exchanges = %+v, want one 2-item batch exchange with 2 payload bytes", snap.Exchanges)
	}
}

func TestWriteObservation__RecordsTruncateAndUnlinkLabels(t *testing.T) {
	d := startBatchTestDaemon(t)
	obsPath := filepath.Join(t.TempDir(), "report.json")
	fs := testFS(t, d, []string{"/scratch/prepare"}, obsPath)
	h := openForWrite(t, fs, "/scratch/prepare/a", uint32(os.O_RDWR))
	if _, err := fs.Do(&proto.FxReq{Op: proto.FxFtruncate, Handle: h, Offset: 0}); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if _, err := fs.Do(&proto.FxReq{Op: proto.FxUnlink, Path: "/scratch/prepare/a"}); err != nil {
		t.Fatalf("unlink: %v", err)
	}
	if err := fs.PublishWriteObservation(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	raw, err := os.ReadFile(obsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(raw), "\n") {
		t.Fatal("report is not newline-terminated")
	}
	var doc WriteObservation
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("report is not valid JSON: %v", err)
	}
	byOp := map[string]WriteOpRecord{}
	for _, op := range doc.Operations {
		byOp[op.Op] = op
	}
	for _, want := range []string{"truncate", "unlink"} {
		op, ok := byOp[want]
		if !ok {
			t.Fatalf("missing %q operation in %+v", want, doc.Operations)
		}
		if op.Result != "ok" || op.Mode != "single" {
			t.Fatalf("%s operation = %+v, want ok single", want, op)
		}
	}
	exOp := map[string]WriteExchange{}
	for _, ex := range doc.Exchanges {
		exOp[ex.Op] = ex
	}
	for _, want := range []string{"truncate", "unlink"} {
		ex, ok := exOp[want]
		if !ok {
			t.Fatalf("missing %q exchange in %+v", want, doc.Exchanges)
		}
		if ex.Mode != "single" || ex.Items != 1 || ex.PayloadBytes != 0 || ex.Outcome != "reply" {
			t.Fatalf("%s exchange = %+v, want single reply with no payload", want, ex)
		}
	}
}
