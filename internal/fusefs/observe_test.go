package fusefs

import (
	"encoding/json"
	"os"
	"path/filepath"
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
	found := map[string]string{}
	for _, phase := range doc.Phases {
		for _, op := range phase.Ops {
			found[op.Op] = op.Category
			if op.Count == 0 {
				t.Fatalf("op %s has zero count", op.Op)
			}
		}
	}
	if found["lookup"] != "metadata" {
		t.Fatalf("lookup category = %q", found["lookup"])
	}
	if found["read"] != "content" {
		t.Fatalf("read category = %q", found["read"])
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
	root := &Node{state: newMountState(&Layout{})}
	done = root.observeBegin("lookup")
	done(0)
}
