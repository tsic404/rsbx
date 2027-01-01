package sandbox

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"testing"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"rsbx/internal/proto"
	"rsbx/internal/rpc"
)

func observationMonotonicMS() int64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		panic(err)
	}
	return ts.Sec*1000 + ts.Nsec/1e6
}

// observationProbe records the worker's own write call and monotonic window so
// report timing can be checked against the real client-side boundary.
type observationProbe struct {
	StartMS      int64 `json:"start_ms"`
	EndMS        int64 `json:"end_ms"`
	OK           bool  `json:"ok"`
	WriteCalls   int   `json:"write_calls"`
	PayloadBytes int   `json:"payload_bytes"`
}

type observationWireRequest struct {
	AtMS      int64
	Type      byte
	Op        byte
	Flags     uint32
	DataBytes int
}

// observationWire records the request frames the daemon actually received.
// Counts and timing expectations come from this record, never from the report.
type observationWire struct {
	mu       sync.Mutex
	requests []observationWireRequest
}

func (w *observationWire) record(req observationWireRequest) {
	w.mu.Lock()
	w.requests = append(w.requests, req)
	w.mu.Unlock()
}

func (w *observationWire) recordFrame(f proto.Frame, atMS int64) {
	switch f.Type {
	case proto.TFxReq:
		req, err := proto.DecodeFxReq(f.Payload)
		if err != nil {
			return
		}
		w.record(observationWireRequest{AtMS: atMS, Type: f.Type, Op: req.Op, Flags: req.Flags, DataBytes: len(req.Data)})
	case proto.TBatchReq:
		batch, err := proto.DecodeBatchReq(f.Payload)
		if err != nil {
			return
		}
		for _, item := range batch.Items {
			w.record(observationWireRequest{AtMS: atMS, Type: f.Type, Op: item.Op, Flags: item.Flags, DataBytes: len(item.Data)})
		}
	}
}

func (w *observationWire) snapshot() []observationWireRequest {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]observationWireRequest{}, w.requests...)
}

func (w *observationWire) countOp(op byte) int {
	n := 0
	for _, req := range w.snapshot() {
		if req.Op == op {
			n++
		}
	}
	return n
}

func (w *observationWire) dataBytes(op byte) int {
	n := 0
	for _, req := range w.snapshot() {
		if req.Op == op {
			n += req.DataBytes
		}
	}
	return n
}

func (w *observationWire) opSequence() []byte {
	seq := []byte{}
	for _, req := range w.snapshot() {
		seq = append(seq, req.Op)
	}
	return seq
}

func (w *observationWire) arrivalsByOp() map[byte][]int64 {
	byOp := map[byte][]int64{}
	for _, req := range w.snapshot() {
		byOp[req.Op] = append(byOp[req.Op], req.AtMS)
	}
	return byOp
}

// observationTapConn parses request frames before handing them to the daemon,
// so the wire record sees the same bytes the daemon serves.
type observationTapConn struct {
	net.Conn
	wire    *observationWire
	pending []byte
}

func newObservationTapConn(conn net.Conn, wire *observationWire) *observationTapConn {
	return &observationTapConn{Conn: conn, wire: wire}
}

func (c *observationTapConn) Read(p []byte) (int, error) {
	if len(c.pending) == 0 {
		frame, err := proto.ReadFrame(c.Conn)
		if err != nil {
			return 0, err
		}
		c.wire.recordFrame(frame, observationMonotonicMS())
		raw := make([]byte, 5+len(frame.Payload))
		binary.BigEndian.PutUint32(raw[:4], uint32(len(frame.Payload)))
		raw[4] = frame.Type
		copy(raw[5:], frame.Payload)
		c.pending = raw
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func wireOpName(op byte) string {
	switch op {
	case proto.FxOpen:
		return "FxOpen"
	case proto.FxPwrite:
		return "FxPwrite"
	case proto.FxClose:
		return "FxClose"
	case proto.FxFsync:
		return "FxFsync"
	case proto.FxFtruncate:
		return "FxFtruncate"
	case proto.FxRename:
		return "FxRename"
	case proto.FxUnlink:
		return "FxUnlink"
	default:
		return fmt.Sprintf("op(0x%02x)", op)
	}
}

func wireOpNames(ops []byte) []string {
	names := make([]string, 0, len(ops))
	for _, op := range ops {
		names = append(names, wireOpName(op))
	}
	return names
}

func wireReportLabel(req observationWireRequest) (string, bool) {
	switch req.Op {
	case proto.FxOpen:
		if req.Flags&uint32(unix.O_CREAT) != 0 {
			return "create", true
		}
	case proto.FxPwrite:
		return "write", true
	case proto.FxClose:
		return "close", true
	case proto.FxFsync:
		return "fsync", true
	case proto.FxFtruncate:
		return "truncate", true
	case proto.FxRename:
		return "rename", true
	case proto.FxUnlink:
		return "unlink", true
	}
	return "", false
}

func reportLabelWireOp(label string) (byte, bool) {
	switch label {
	case "create":
		return proto.FxOpen, true
	case "write":
		return proto.FxPwrite, true
	case "close":
		return proto.FxClose, true
	case "fsync":
		return proto.FxFsync, true
	case "truncate":
		return proto.FxFtruncate, true
	case "rename":
		return proto.FxRename, true
	case "unlink":
		return proto.FxUnlink, true
	default:
		return 0, false
	}
}

func assertIndependentWriteRecord(t *testing.T, wire *observationWire, probe observationProbe, payloadLen int) {
	t.Helper()
	if !probe.OK {
		t.Fatalf("independent write probe failed: %+v", probe)
	}
	if probe.WriteCalls != 1 {
		t.Fatalf("independent write probe calls = %d, want 1", probe.WriteCalls)
	}
	if probe.PayloadBytes != payloadLen {
		t.Fatalf("independent write probe payload = %d bytes, want %d", probe.PayloadBytes, payloadLen)
	}
	if probe.StartMS <= 0 || probe.EndMS < probe.StartMS {
		t.Fatalf("independent write probe window = [%d,%d], want positive monotonic start not after end", probe.StartMS, probe.EndMS)
	}
	seq := wire.opSequence()
	if len(seq) != 3 || seq[0] != proto.FxOpen || seq[1] != proto.FxPwrite || seq[2] != proto.FxClose {
		t.Fatalf("independent wire record op sequence = %v, want [FxOpen FxPwrite FxClose]", wireOpNames(seq))
	}
	if got := wire.dataBytes(proto.FxPwrite); got != payloadLen {
		t.Fatalf("independent wire record write payload = %d bytes, want %d", got, payloadLen)
	}
}

type rawObservationReport struct {
	Version    *int                      `json:"version"`
	SessionID  *string                   `json:"session_id"`
	Operations *[]rawObservationOp       `json:"operations"`
	Exchanges  *[]rawObservationExchange `json:"exchanges"`
}

type rawObservationOp struct {
	Op        *string `json:"op"`
	Result    *string `json:"result"`
	StartMS   *int64  `json:"start_ms"`
	LatencyMS *int64  `json:"latency_ms"`
	Mode      *string `json:"mode"`
	CollectMS *int64  `json:"collect_ms"`
}

type rawObservationExchange struct {
	Op           *string         `json:"op"`
	SendMS       *int64          `json:"send_ms"`
	Mode         *string         `json:"mode"`
	Items        *int            `json:"items"`
	PayloadBytes *int64          `json:"payload_bytes"`
	Outcome      *string         `json:"outcome"`
	Reason       json.RawMessage `json:"reason"`
}

func requireReportField(t *testing.T, where, field string, present bool) {
	t.Helper()
	if !present {
		t.Fatalf("%s missing required field %s", where, field)
	}
}

func validatePublishedObservation(t *testing.T, raw []byte, sessionID, payload string, probe observationProbe, wire *observationWire) {
	t.Helper()
	if !utf8.Valid(raw) || len(raw) == 0 || raw[len(raw)-1] != '\n' {
		t.Fatalf("observation is not complete newline-terminated UTF-8: %q", raw)
	}
	var report rawObservationReport
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatalf("observation is not valid report JSON: %v", err)
	}
	requireReportField(t, "report", "version", report.Version != nil)
	requireReportField(t, "report", "session_id", report.SessionID != nil)
	requireReportField(t, "report", "operations", report.Operations != nil)
	requireReportField(t, "report", "exchanges", report.Exchanges != nil)
	for i, op := range *report.Operations {
		where := fmt.Sprintf("report operation[%d]", i)
		requireReportField(t, where, "op", op.Op != nil)
		requireReportField(t, where, "result", op.Result != nil)
		requireReportField(t, where, "start_ms", op.StartMS != nil)
		requireReportField(t, where, "latency_ms", op.LatencyMS != nil)
		requireReportField(t, where, "mode", op.Mode != nil)
		requireReportField(t, where, "collect_ms", op.CollectMS != nil)
	}
	for i, ex := range *report.Exchanges {
		where := fmt.Sprintf("report exchange[%d]", i)
		requireReportField(t, where, "op", ex.Op != nil)
		requireReportField(t, where, "send_ms", ex.SendMS != nil)
		requireReportField(t, where, "mode", ex.Mode != nil)
		requireReportField(t, where, "items", ex.Items != nil)
		requireReportField(t, where, "payload_bytes", ex.PayloadBytes != nil)
		requireReportField(t, where, "outcome", ex.Outcome != nil)
		requireReportField(t, where, "reason", len(ex.Reason) != 0)
	}
	var doc rpc.WriteObservation
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("observation is not valid typed report JSON: %v", err)
	}
	if doc.Version != 1 || doc.SessionID != sessionID {
		t.Fatalf("report header = version %d session %q, want version 1 session %q", doc.Version, doc.SessionID, sessionID)
	}

	requests := wire.snapshot()
	expectedOps := map[string]int{}
	for _, req := range requests {
		label, ok := wireReportLabel(req)
		if !ok {
			t.Fatalf("independent wire request %s has no write-observation label", wireOpName(req.Op))
		}
		expectedOps[label]++
	}
	if len(doc.Operations) != len(requests) {
		t.Fatalf("report operations = %d, want %d from independent wire requests", len(doc.Operations), len(requests))
	}
	if len(doc.Exchanges) != len(requests) {
		t.Fatalf("report exchanges = %d, want %d from independent wire requests", len(doc.Exchanges), len(requests))
	}
	actualOps := map[string]int{}
	for _, op := range doc.Operations {
		actualOps[op.Op]++
	}
	for label, want := range expectedOps {
		if got := actualOps[label]; got != want {
			t.Fatalf("report %s operations = %d, want %d from independent wire requests", label, got, want)
		}
	}
	for label, got := range actualOps {
		if _, ok := expectedOps[label]; !ok {
			t.Fatalf("report operation %q (%d) has no independent wire request", label, got)
		}
	}
	actualExchanges := map[string]int{}
	for _, ex := range doc.Exchanges {
		actualExchanges[ex.Op]++
	}
	for label, want := range expectedOps {
		if got := actualExchanges[label]; got != want {
			t.Fatalf("report %s exchanges = %d, want %d from independent wire requests", label, got, want)
		}
	}
	for label, got := range actualExchanges {
		if _, ok := expectedOps[label]; !ok {
			t.Fatalf("report exchange %q (%d) has no independent wire request", label, got)
		}
	}

	windowLow, windowHigh := probe.StartMS, probe.EndMS
	for i, op := range doc.Operations {
		if op.Result != "ok" || op.Mode != "single" {
			t.Fatalf("report operation[%d] %s result/mode = %q/%q, want ok/single", i, op.Op, op.Result, op.Mode)
		}
		if op.StartMS < windowLow-5 || op.StartMS > windowHigh+5 {
			t.Fatalf("report operation[%d] %s start_ms %d outside independent client window [%d,%d]", i, op.Op, op.StartMS, windowLow, windowHigh)
		}
		if op.LatencyMS < 0 {
			t.Fatalf("report operation[%d] %s latency_ms = %d, want non-negative", i, op.Op, op.LatencyMS)
		}
		if op.StartMS+op.LatencyMS > windowHigh+5 {
			t.Fatalf("report operation[%d] %s completion %d later than independent client end %d", i, op.Op, op.StartMS+op.LatencyMS, windowHigh)
		}
		if op.CollectMS != 0 {
			t.Fatalf("report operation[%d] %s collect_ms = %d, want 0 with batching disabled", i, op.Op, op.CollectMS)
		}
	}
	arrivals := wire.arrivalsByOp()
	cursor := map[byte]int{}
	var writeExchangePayload int64
	for i, ex := range doc.Exchanges {
		if ex.Mode != "single" || ex.Items != 1 || ex.Outcome != "reply" {
			t.Fatalf("report exchange[%d] %s mode/items/outcome = %q/%d/%q, want single/1/reply", i, ex.Op, ex.Mode, ex.Items, ex.Outcome)
		}
		if ex.Reason == nil || *ex.Reason != "disabled" {
			t.Fatalf("report exchange[%d] %s reason = %v, want disabled", i, ex.Op, ex.Reason)
		}
		switch ex.Op {
		case "write":
			writeExchangePayload += ex.PayloadBytes
		case "create", "close":
			if ex.PayloadBytes != 0 {
				t.Fatalf("report exchange[%d] %s payload_bytes = %d, want 0", i, ex.Op, ex.PayloadBytes)
			}
		default:
			t.Fatalf("report exchange[%d] has unexpected op %q", i, ex.Op)
		}
		if ex.SendMS < windowLow-5 || ex.SendMS > windowHigh+5 {
			t.Fatalf("report exchange[%d] %s send_ms %d outside independent client window [%d,%d]", i, ex.Op, ex.SendMS, windowLow, windowHigh)
		}
		wireOp, ok := reportLabelWireOp(ex.Op)
		if !ok {
			t.Fatalf("report exchange[%d] op %q has no wire op", i, ex.Op)
		}
		list := arrivals[wireOp]
		idx := cursor[wireOp]
		if idx >= len(list) {
			t.Fatalf("report exchange[%d] %s has no matching independent wire request", i, ex.Op)
		}
		arrival := list[idx]
		cursor[wireOp] = idx + 1
		if ex.SendMS > arrival {
			t.Fatalf("report exchange[%d] %s send_ms %d later than independent wire arrival %d", i, ex.Op, ex.SendMS, arrival)
		}
		if arrival > windowHigh+5 {
			t.Fatalf("independent wire arrival %d for %s later than client end %d", arrival, ex.Op, windowHigh)
		}
	}
	if writeExchangePayload != int64(wire.dataBytes(proto.FxPwrite)) {
		t.Fatalf("report write exchanges payload_bytes = %d, want %d from independent wire record", writeExchangePayload, wire.dataBytes(proto.FxPwrite))
	}
	if writeExchangePayload != int64(len(payload)) {
		t.Fatalf("report write exchanges payload_bytes = %d, want fixture payload %d", writeExchangePayload, len(payload))
	}
}
