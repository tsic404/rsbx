package rpc

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

// WriteObservation is the RSBX_WRITE_OBSERVATION document (C-31). It keeps
// only semantic op names, timings and counts: no path, content or credential
// ever enters the report.
type WriteObservation struct {
	Version    int             `json:"version"`
	SessionID  string          `json:"session_id"`
	Operations []WriteOpRecord `json:"operations"`
	Exchanges  []WriteExchange `json:"exchanges"`
}

// WriteOpRecord is one logical write-path operation in the client view.
type WriteOpRecord struct {
	Op        string `json:"op"`
	Result    string `json:"result"`
	StartMS   int64  `json:"start_ms"`
	LatencyMS int64  `json:"latency_ms"`
	Mode      string `json:"mode"`
	CollectMS int64  `json:"collect_ms"`
}

// WriteExchange is one emitted remote write-path exchange. A whole batch is
// one exchange; its Reason is null.
type WriteExchange struct {
	Op           string  `json:"op"`
	SendMS       int64   `json:"send_ms"`
	Mode         string  `json:"mode"`
	Items        int     `json:"items"`
	PayloadBytes int64   `json:"payload_bytes"`
	Outcome      string  `json:"outcome"`
	Reason       *string `json:"reason"`
}

type writeObserver struct {
	mu        sync.Mutex
	path      string
	sessionID string
	clock     func() int64
	ops       []WriteOpRecord
	exchanges []WriteExchange
}

func newWriteObserver(path, sessionID string, clock func() int64) *writeObserver {
	return &writeObserver{path: path, sessionID: sessionID, clock: clock,
		ops: []WriteOpRecord{}, exchanges: []WriteExchange{}}
}

// monotonicMS returns CLOCK_MONOTONIC in milliseconds, the clock base the
// report specifies for every timestamp and duration.
func monotonicMS() int64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return ts.Sec*1000 + ts.Nsec/1e6
}

func (o *writeObserver) now() int64 {
	if o == nil {
		return 0
	}
	if o.clock != nil {
		return o.clock()
	}
	return monotonicMS()
}

func (o *writeObserver) addOp(rec WriteOpRecord) {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.ops = append(o.ops, rec)
	o.mu.Unlock()
}

func (o *writeObserver) addExchange(rec WriteExchange) {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.exchanges = append(o.exchanges, rec)
	o.mu.Unlock()
}

// Publish writes the report exactly once at its configured path. It never
// overwrites an existing target and never leaves a partial report there: the
// complete document is written to a sibling temporary file and linked into
// place, which fails atomically if the target exists.
func (o *writeObserver) Publish() error {
	if o == nil || o.path == "" {
		return nil
	}
	if !filepath.IsAbs(o.path) {
		return fmt.Errorf("write observation path %q is not absolute", o.path)
	}
	parent := filepath.Dir(o.path)
	fi, err := os.Stat(parent)
	if err != nil {
		return fmt.Errorf("write observation parent %q: %w", parent, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("write observation parent %q is not a directory", parent)
	}
	o.mu.Lock()
	doc := WriteObservation{
		Version:    1,
		SessionID:  o.sessionID,
		Operations: append([]WriteOpRecord{}, o.ops...),
		Exchanges:  append([]WriteExchange{}, o.exchanges...),
	}
	o.mu.Unlock()
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(parent, ".rsbx-write-observation-*")
	if err != nil {
		return fmt.Errorf("create write observation temporary file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write write observation temporary file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close write observation temporary file: %w", err)
	}
	if err := os.Link(tmpName, o.path); err != nil {
		return fmt.Errorf("publish write observation %q: %w", o.path, err)
	}
	return nil
}

// Snapshot returns a copy of the current records for in-process checks.
func (o *writeObserver) Snapshot() WriteObservation {
	if o == nil {
		return WriteObservation{Version: 1, Operations: []WriteOpRecord{}, Exchanges: []WriteExchange{}}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return WriteObservation{Version: 1, SessionID: o.sessionID,
		Operations: append([]WriteOpRecord{}, o.ops...),
		Exchanges:  append([]WriteExchange{}, o.exchanges...)}
}
