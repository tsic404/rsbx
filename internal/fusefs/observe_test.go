package fusefs

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

func TestFuseObserver__RecordsPhasesCategoriesLatencyAndResults(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	current := base
	obs := newObserver("", time.Second, func() time.Time { return current })

	finish := obs.begin("lookup")
	current = base.Add(200 * time.Millisecond)
	finish(0)

	finish = obs.begin("read")
	current = base.Add(1500 * time.Millisecond)
	finish(syscall.EIO)

	finish = obs.begin("write")
	current = base.Add(1700 * time.Millisecond)
	finish(0)

	finish = obs.begin("mystery")
	current = base.Add(1800 * time.Millisecond)
	finish(0)

	doc := obs.snapshot()
	if len(doc.Phases) != 2 {
		t.Fatalf("phases = %+v, want two buckets", doc.Phases)
	}
	if doc.Phases[0].Phase != "0s" || len(doc.Phases[0].Ops) != 2 {
		t.Fatalf("first phase = %+v", doc.Phases[0])
	}
	ops := map[string]ObservedOp{}
	for _, op := range doc.Phases[0].Ops {
		ops[op.Op] = op
	}
	lookup := ops["lookup"]
	if lookup.Op != "lookup" || lookup.Category != "metadata" || lookup.Count != 1 || lookup.TotalNanos != int64(200*time.Millisecond) {
		t.Fatalf("lookup observation = %+v", lookup)
	}
	if got := ops["read"]; got.Category != "content" || got.Errors != 1 || got.TotalNanos != int64(1300*time.Millisecond) {
		t.Fatalf("read observation = %+v", got)
	}
	if doc.Phases[1].Phase != "1s" {
		t.Fatalf("second phase = %+v", doc.Phases[1])
	}
	ops = map[string]ObservedOp{}
	for _, op := range doc.Phases[1].Ops {
		ops[op.Op] = op
	}
	if got := ops["write"]; got.Category != "mutation" || got.Errors != 0 {
		t.Fatalf("write observation = %+v", got)
	}
	if got := ops["mystery"]; got.Category != "other" {
		t.Fatalf("unknown op observation = %+v", got)
	}
}

func TestFuseObserver__WritesJSONWhenMountCloses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "observation.json")
	t.Setenv(observeEnv, path)
	root, remote, _ := newContentCacheRoot(t, nil)
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("alpha"), 0o644)
	node, _ := lookupNode(t, root, "/skills/a")
	_ = readAllFromNode(t, node)
	dir, _ := lookupNode(t, root, "/skills")
	stream, errno := dir.Readdir(context.Background())
	if errno != 0 {
		t.Fatalf("readdir: %v", errno)
	}
	for stream.HasNext() {
		if _, errno := stream.Next(); errno != 0 {
			t.Fatalf("readdir entry: %v", errno)
		}
	}
	stream.Close()
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("observation file: %v", err)
	}
	var doc FuseObservation
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Phases) == 0 {
		t.Fatal("observation contains no startup phases")
	}
	found := map[string]ObservedOp{}
	for _, phase := range doc.Phases {
		for _, op := range phase.Ops {
			if op.Count == 0 {
				t.Fatalf("op %s has zero count", op.Op)
			}
			combined := found[op.Op]
			combined.Op = op.Op
			combined.Category = op.Category
			combined.Count += op.Count
			combined.Errors += op.Errors
			combined.TotalNanos += op.TotalNanos
			combined.MaxNanos = max(combined.MaxNanos, op.MaxNanos)
			found[op.Op] = combined
		}
	}
	if found["lookup"].Category != "metadata" {
		t.Fatalf("lookup category = %q", found["lookup"].Category)
	}
	if found["read"].Category != "content" {
		t.Fatalf("read category = %q", found["read"].Category)
	}
	if readdir := found["readdir"]; readdir.Category != "metadata" || readdir.Count != 1 || readdir.Errors != 0 || readdir.TotalNanos < 0 {
		t.Fatalf("readdir observation = %+v", readdir)
	}
}

// The kernel opens a mounted directory through OpendirHandle and pulls entries
// from Readdirent, so Node.Readdir never runs on a real mount. The listing must
// still appear as one readdir with readable latency and result.
func TestFuseObserver__KernelDirectoryWalkRecordsReaddir(t *testing.T) {
	path := filepath.Join(t.TempDir(), "observation.json")
	t.Setenv(observeEnv, path)
	root, remote := sourceRoot(t, &Layout{})
	daemonFile(t, remote, "/proj/one", []byte("1"), 0o644)
	daemonFile(t, remote, "/proj/two", []byte("2"), 0o644)
	node, _ := lookupNode(t, root, "/proj")
	fh, _, errno := node.OpendirHandle(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatalf("opendir: %v", errno)
	}
	h := fh.(*handle)
	var names []string
	for {
		entry, errno := h.Readdirent(context.Background())
		if errno != 0 {
			t.Fatalf("readdirent: %v", errno)
		}
		if entry == nil {
			break
		}
		names = append(names, entry.Name)
	}
	h.Release(context.Background())
	if !slices.Equal(names, []string{"one", "two"}) {
		t.Fatalf("listing = %v, want [one two]", names)
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("observation file: %v", err)
	}
	var doc FuseObservation
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	readdir := ObservedOp{}
	for _, phase := range doc.Phases {
		for _, op := range phase.Ops {
			if op.Op == "readdir" {
				readdir.Category = op.Category
				readdir.Count += op.Count
				readdir.Errors += op.Errors
				readdir.TotalNanos += op.TotalNanos
				readdir.MaxNanos = max(readdir.MaxNanos, op.MaxNanos)
			}
		}
	}
	if readdir.Category != "metadata" || readdir.Count != 1 || readdir.Errors != 0 || readdir.TotalNanos < 0 || readdir.MaxNanos < 0 {
		t.Fatalf("readdir observation = %+v", readdir)
	}
}

func TestFuseObserverEnv__InvalidBucketFallsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "obs.json")
	t.Setenv(observeEnv, path)
	t.Setenv(observeBucketEnv, "not-a-duration")
	obs := newObserverFromEnv()
	if obs == nil || obs.bucket != time.Second {
		t.Fatalf("observer = %+v", obs)
	}
}

func TestFuseObserver__NilZeroBucketAndWriteErrorBranches(t *testing.T) {
	var nilObs *fuseObserver
	done := nilObs.begin("lookup")
	done(0)
	nilObs.recordOp("lookup", 0, 0, false)
	nilObs.write()

	obs := newObserver("", 0, nil)
	if obs.bucket != time.Second || obs.now == nil {
		t.Fatalf("defaults not applied: %+v", obs)
	}
	obs.recordOp("read", -time.Second, -time.Second, true)
	doc := obs.snapshot()
	if len(doc.Phases) != 1 || doc.Phases[0].Phase != "0s" {
		t.Fatalf("negative offsets = %+v", doc.Phases)
	}
	if op := doc.Phases[0].Ops[0]; op.Errors != 1 || op.TotalNanos != 0 || op.MaxNanos != 0 {
		t.Fatalf("negative latency clamped wrong: %+v", op)
	}
	// A write that cannot create its file is ignored rather than failing close.
	bad := newObserver(t.TempDir(), time.Second, time.Now)
	bad.write()
}

func TestFuseObserverEnv__AcceptsValidBucket(t *testing.T) {
	t.Setenv(observeEnv, filepath.Join(t.TempDir(), "obs.json"))
	t.Setenv(observeBucketEnv, "250ms")
	obs := newObserverFromEnv()
	if obs == nil || obs.bucket != 250*time.Millisecond {
		t.Fatalf("bucket = %+v", obs)
	}
}

func TestObserveBeginWithoutState__IsNoop(t *testing.T) {
	done := (&Node{}).observeBegin("lookup")
	done(0)
	done = (&handle{}).observeBegin("readdir")
	done(0)
	root := &Node{state: newMountState(&Layout{})}
	done = root.observeBegin("lookup")
	done(0)
}
