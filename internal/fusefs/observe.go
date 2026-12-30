package fusefs

import (
	"encoding/json"
	"os"
	"sort"
	"sync"
	"syscall"
	"time"
)

const (
	observeEnv       = "RSBX_FUSE_OBSERVATION"
	observeBucketEnv = "RSBX_FUSE_OBSERVATION_BUCKET"
)

// ObservedOp is one FUSE operation category's contribution to a phase.
type ObservedOp struct {
	Op         string `json:"op"`
	Category   string `json:"category"`
	Count      uint64 `json:"count"`
	Errors     uint64 `json:"errors"`
	TotalNanos int64  `json:"total_nanos"`
	MaxNanos   int64  `json:"max_nanos"`
}

// ObservedPhase groups operations by startup phase. A phase is a time bucket
// relative to mount creation, so the same scenario can be compared between a
// baseline (cache off) and a candidate (cache on) run.
type ObservedPhase struct {
	Phase           string       `json:"phase"`
	PhaseStartNanos int64        `json:"phase_start_nanos"`
	Ops             []ObservedOp `json:"ops"`
}

// FuseObservation is the JSON document written when the mount closes and
// RSBX_FUSE_OBSERVATION names an output file.
type FuseObservation struct {
	Started     time.Time       `json:"started"`
	BucketNanos int64           `json:"bucket_nanos"`
	Phases      []ObservedPhase `json:"phases"`
}

type fuseObserver struct {
	mu     sync.Mutex
	path   string
	start  time.Time
	bucket time.Duration
	now    func() time.Time
	phases map[int64]map[string]*observedAcc
}

type observedAcc struct {
	op         string
	category   string
	count      uint64
	errors     uint64
	totalNanos int64
	maxNanos   int64
}

func newObserverFromEnv() *fuseObserver {
	path := os.Getenv(observeEnv)
	if path == "" {
		return nil
	}
	bucket := time.Second
	if raw := os.Getenv(observeBucketEnv); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			bucket = d
		}
	}
	return newObserver(path, bucket, time.Now)
}

func newObserver(path string, bucket time.Duration, now func() time.Time) *fuseObserver {
	if bucket <= 0 {
		bucket = time.Second
	}
	if now == nil {
		now = time.Now
	}
	return &fuseObserver{
		path:   path,
		start:  now(),
		bucket: bucket,
		now:    now,
		phases: map[int64]map[string]*observedAcc{},
	}
}

func (o *fuseObserver) begin(op string) func(syscall.Errno) {
	if o == nil {
		return func(syscall.Errno) {}
	}
	started := o.now()
	return func(errno syscall.Errno) {
		o.recordOp(op, started.Sub(o.start), o.now().Sub(started), errno != 0)
	}
}

func (n *Node) observeBegin(op string) func(syscall.Errno) {
	if n == nil || n.state == nil {
		return func(syscall.Errno) {}
	}
	return n.state.observe.begin(op)
}

func (h *handle) observeBegin(op string) func(syscall.Errno) {
	if h == nil || h.state == nil {
		return func(syscall.Errno) {}
	}
	return h.state.observe.begin(op)
}

func opCategory(op string) string {
	switch op {
	case "lookup", "getattr", "readdir", "readlink":
		return "metadata"
	case "open", "read":
		return "content"
	case "write", "create", "mkdir", "unlink", "rmdir", "rename", "setattr", "symlink", "link":
		return "mutation"
	default:
		return "other"
	}
}

// recordOp attributes an operation to the time bucket in which it started, so
// a slow operation belongs to the startup phase that issued it rather than to
// the phase in which it finished.
func (o *fuseObserver) recordOp(op string, offset, elapsed time.Duration, failed bool) {
	if o == nil {
		return
	}
	if offset < 0 {
		offset = 0
	}
	if elapsed < 0 {
		elapsed = 0
	}
	phase := int64(offset / o.bucket)
	nanos := elapsed.Nanoseconds()
	o.mu.Lock()
	defer o.mu.Unlock()
	bucket := o.phases[phase]
	if bucket == nil {
		bucket = map[string]*observedAcc{}
		o.phases[phase] = bucket
	}
	acc := bucket[op]
	if acc == nil {
		acc = &observedAcc{op: op, category: opCategory(op)}
		bucket[op] = acc
	}
	acc.count++
	if failed {
		acc.errors++
	}
	acc.totalNanos += nanos
	if nanos > acc.maxNanos {
		acc.maxNanos = nanos
	}
}

func phaseLabel(index int64, bucket time.Duration) string {
	return (time.Duration(index) * bucket).String()
}

func (o *fuseObserver) snapshot() FuseObservation {
	o.mu.Lock()
	defer o.mu.Unlock()
	doc := FuseObservation{Started: o.start, BucketNanos: o.bucket.Nanoseconds()}
	indices := make([]int64, 0, len(o.phases))
	for idx := range o.phases {
		indices = append(indices, idx)
	}
	sort.Slice(indices, func(a, b int) bool { return indices[a] < indices[b] })
	for _, idx := range indices {
		bucket := o.phases[idx]
		ops := make([]string, 0, len(bucket))
		for op := range bucket {
			ops = append(ops, op)
		}
		sort.Strings(ops)
		phase := ObservedPhase{
			Phase:           phaseLabel(idx, o.bucket),
			PhaseStartNanos: int64(idx) * o.bucket.Nanoseconds(),
		}
		for _, op := range ops {
			acc := bucket[op]
			phase.Ops = append(phase.Ops, ObservedOp{
				Op:         acc.op,
				Category:   acc.category,
				Count:      acc.count,
				Errors:     acc.errors,
				TotalNanos: acc.totalNanos,
				MaxNanos:   acc.maxNanos,
			})
		}
		doc.Phases = append(doc.Phases, phase)
	}
	return doc
}

func (o *fuseObserver) write() {
	if o == nil || o.path == "" {
		return
	}
	data, _ := json.MarshalIndent(o.snapshot(), "", "  ")
	_ = os.WriteFile(o.path, append(data, 0x0a), 0o644)
}
