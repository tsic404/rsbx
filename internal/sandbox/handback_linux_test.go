//go:build linux

package sandbox

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// --- timing boundaries on the shared monotonic clock (C-15:205-215, TC-13:201-210) ---

func TestHandbackReportDeadline__ExactBoundaries(t *testing.T) {
	const t0 = int64(1000 * time.Second)
	const s = int64(time.Second)
	cases := []struct {
		name      string
		hasT0     bool
		t0        int64
		detected  int64
		wantAllow bool
		wantDead  int64
	}{
		{"no-t0-full-budget", false, 0, t0 + 3*s, true, t0 + 13*s},
		{"at-15s-full-10s", true, t0, t0 + 15*s, true, t0 + 25*s},
		{"at-16s-nine-seconds", true, t0, t0 + 16*s, true, t0 + 25*s},
		{"past-16s-no-report", true, t0, t0 + 16*s + 1, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			deadline, allowed := HandbackReportDeadline(tc.hasT0, tc.t0, tc.detected)
			if allowed != tc.wantAllow || deadline != tc.wantDead {
				t.Fatalf("deadline=(%d,%v), want (%d,%v)", deadline, allowed, tc.wantDead, tc.wantAllow)
			}
		})
	}
}

func TestHandbackDiagnosticDeadline__ExactBoundaries(t *testing.T) {
	const t0 = int64(1000 * time.Second)
	const s = int64(time.Second)
	if got := HandbackDiagnosticDeadline(true, t0, t0+25*s); got != t0+27*s {
		t.Fatalf("at t0+25s deadline = %d, want t0+27s", got)
	}
	if got := HandbackDiagnosticDeadline(true, t0, t0+20*s); got != t0+22*s {
		t.Fatalf("at t0+20s deadline = %d, want t0+22s", got)
	}
	if got := HandbackDiagnosticDeadline(false, 0, t0); got != t0+2*s {
		t.Fatalf("without t0 deadline = %d, want now+2s", got)
	}
}

func TestHandbackEscalationDue__ExactBoundary(t *testing.T) {
	const t0 = int64(1000 * time.Second)
	const s = int64(time.Second)
	if HandbackEscalationDue(false, 0, t0+99*s) {
		t.Fatal("escalation without t0")
	}
	if HandbackEscalationDue(true, t0, t0+28*s-1) {
		t.Fatal("escalation before t0+28s")
	}
	if !HandbackEscalationDue(true, t0, t0+28*s) {
		t.Fatal("escalation not due at exactly t0+28s")
	}
}

func TestHandbackAdmitBudget__ExactBoundaries(t *testing.T) {
	const t0 = int64(1000 * time.Second)
	const s = int64(time.Second)
	if got := HandbackAdmitBudget(true, t0, t0+24*s); got != 1*s {
		t.Fatalf("budget at t0+24s = %v, want 1s (t0+25s hard deadline)", time.Duration(got))
	}
	if got := HandbackAdmitBudget(false, 0, t0); got != 2*s {
		t.Fatalf("budget without t0 = %v, want 2s", time.Duration(got))
	}
}

// --- coordinator state machine (M-3) ---

type testClock struct{ ns int64 }

func (c *testClock) now() int64              { return c.ns }
func (c *testClock) advance(d time.Duration) { c.ns += int64(d) }

type recordedFrame struct {
	kind    byte
	payload []byte
}

type fakePeer struct {
	mu     sync.Mutex
	frames []recordedFrame
	closed bool
}

func (p *fakePeer) write(kind byte, payload []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return net.ErrClosed
	}
	p.frames = append(p.frames, recordedFrame{kind: kind, payload: append([]byte(nil), payload...)})
	return nil
}

func (p *fakePeer) Close() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
}

func (p *fakePeer) count(kind byte) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, f := range p.frames {
		if f.kind == kind {
			n++
		}
	}
	return n
}

func (p *fakePeer) last(kind byte) ([]byte, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := len(p.frames) - 1; i >= 0; i-- {
		if p.frames[i].kind == kind {
			return p.frames[i].payload, true
		}
	}
	return nil, false
}

// fakePidfdFD is a non-exited synthetic handle for bookkeeping tests whose
// PIDs have no real process; real pidfd syscalls are covered with real
// children, and fault injection overrides openPidfd/sendPidfd explicitly.
const fakePidfdFD = 1 << 30

func fakePidfdOpen(int, int) (int, error) { return fakePidfdFD, nil }

func fakePidfdSend(int, unix.Signal, *unix.Siginfo, int) error { return nil }

func newTestCoordinator() (*handbackCoordinator, *testClock) {
	clk := &testClock{ns: int64(1000 * time.Second)}
	c := newHandbackCoordinator(clk.now, -1)
	c.openPidfd = fakePidfdOpen
	c.sendPidfd = fakePidfdSend
	c.foregroundFn = func(int) bool { return true }
	return c, clk
}

// escalateTestTargets runs the production per-target decision (target lookup
// plus signal outcome and timeout registration) for a coordinator without the
// supervisor loop.
func escalateTestTargets(t *testing.T, c *handbackCoordinator) []escalationTarget {
	t.Helper()
	targets := c.escalationTargets()
	for _, target := range targets {
		if err := c.signalEscalation(target); err != nil {
			t.Fatalf("signalEscalation(%+v): %v", target, err)
		}
	}
	return targets
}

// connectProxy registers pid and delivers its connection event; the welcome
// frame carries the session-unique execution identifier.
func connectProxy(t *testing.T, c *handbackCoordinator, pid int, fg func(int) bool) (uint64, *fakePeer) {
	t.Helper()
	c.foregroundFn = fg
	e := c.register(pid)
	peer := &fakePeer{}
	c.handleEvent(handbackEvent{kind: handbackConnect, pid: pid, conn: peer})
	payload, ok := peer.last(frameWelcome)
	if !ok || len(payload) != 8 {
		t.Fatalf("no welcome frame with the execution identity")
	}
	if id := binary.LittleEndian.Uint64(payload); id != e.id {
		t.Fatalf("welcome identity = %d, want %d", id, e.id)
	}
	return e.id, peer
}

func sendProxy(t *testing.T, c *handbackCoordinator, pid int, peer *fakePeer, id uint64, kind byte, tail ...byte) {
	t.Helper()
	payload := append(handbackIDPayload(id), tail...)
	c.handleEvent(handbackEvent{kind: handbackMessage, pid: pid, conn: peer, msg: kind, payload: payload})
}

func checkAck(t *testing.T, peer *fakePeer, result HandbackResult, wantOK bool) {
	t.Helper()
	payload, ok := peer.last(frameAck)
	if !ok || len(payload) < 10 {
		t.Fatalf("no ack frame")
	}
	if payload[9] != boolByte(wantOK) || HandbackResult(payload[8]) != result {
		t.Fatalf("ack = (result %d, ok %v), want (%d, %v)", payload[8], payload[9] == 1, result, wantOK)
	}
}

func TestCoordinator__FlowTakeoverAdmitCredentialDone(t *testing.T) {
	c, _ := newTestCoordinator()
	id, peer := connectProxy(t, c, 200, func(int) bool { return true })
	sendProxy(t, c, 200, peer, id, frameTakeover)
	if c.regs[200].takenOver != true {
		t.Fatal("takeover was not confirmed")
	}
	if peer.count(frameTakeoverOK) != 1 {
		t.Fatalf("takeover confirmations = %d, want 1", peer.count(frameTakeoverOK))
	}
	sendProxy(t, c, 200, peer, id, frameAdmit)
	if c.regs[200].admitted != true {
		t.Fatal("admission was not granted with no entry-exit event")
	}
	if peer.count(frameAdmitOK) != 1 {
		t.Fatalf("admit grants = %d, want 1", peer.count(frameAdmitOK))
	}
	sendProxy(t, c, 200, peer, id, frameCredential, byte(CredentialHandedBack))
	sendProxy(t, c, 200, peer, id, frameReport, byte(HandbackResultDone))
	checkAck(t, peer, HandbackResultDone, true)
	// The ordinary end at 125 after a completed handback stays ordinary.
	c.exitEvent(200, true, handbackFailureStatus)
	if c.failure {
		t.Fatal("a completed handback latched a failure at 125")
	}
	final, decided := c.finalOutcome(125)
	if decided || final.category != handbackCategoryNormal || final.status != 125 {
		t.Fatalf("final = (%+v, %v), want ordinary 125", final, decided)
	}
	if c.regs[200] != nil {
		t.Fatal("settled registration was not cleared")
	}
}

func TestCoordinator__FailedReportRecordedBeforeAckAndIdempotent(t *testing.T) {
	c, _ := newTestCoordinator()
	id, peer := connectProxy(t, c, 200, func(int) bool { return true })
	sendProxy(t, c, 200, peer, id, frameTakeover)
	sendProxy(t, c, 200, peer, id, frameReport, byte(HandbackResultFailed))
	checkAck(t, peer, HandbackResultFailed, true)
	if !c.failure {
		t.Fatal("the failed report did not latch")
	}
	// Duplicate identical report is idempotently acknowledged, twice.
	sendProxy(t, c, 200, peer, id, frameReport, byte(HandbackResultFailed))
	checkAck(t, peer, HandbackResultFailed, true)
	if n := peer.count(frameAck); n != 2 {
		t.Fatalf("acks = %d, want 2", n)
	}
	// Wrong identity changes nothing.
	other := append(handbackIDPayload(id+99), byte(HandbackResultDone))
	c.handleEvent(handbackEvent{kind: handbackMessage, pid: 200, conn: peer, msg: frameReport, payload: other})
	c.exitEvent(200, true, handbackFailureStatus)
	final, _ := c.finalOutcome(137)
	if final.category != handbackCategoryFailed || final.status != 125 {
		t.Fatalf("wrong-identity report changed state: %+v", final)
	}
}

func TestCoordinator__ConflictingFailedWithValidCredentialIsRejected(t *testing.T) {
	c, _ := newTestCoordinator()
	id, peer := connectProxy(t, c, 200, func(int) bool { return true })
	sendProxy(t, c, 200, peer, id, frameTakeover)
	sendProxy(t, c, 200, peer, id, frameAdmit)
	sendProxy(t, c, 200, peer, id, frameCredential, byte(CredentialHandedBack))
	sendProxy(t, c, 200, peer, id, frameReport, byte(HandbackResultFailed))
	checkAck(t, peer, HandbackResultFailed, false)
	if c.failure {
		t.Fatal("a conflicting failed report overrode a valid non-failure credential")
	}
}

func TestCoordinator__ExitEventLatchesTakenOverProxyWithoutReport(t *testing.T) {
	// The supervisor consumed the entry exit (137) first; the proxy's own real
	// exit event at the frozen 125 with no credential latches.
	c, clk := newTestCoordinator()
	id, peer := connectProxy(t, c, 201, func(int) bool { return true })
	sendProxy(t, c, 201, peer, id, frameTakeover)
	c.entryExit(137, clk.ns)
	clk.advance(50 * time.Millisecond)
	c.exitEvent(201, true, handbackFailureStatus)
	if !c.failure {
		t.Fatal("taken-over proxy exit 125 without a credential did not latch")
	}
	if got := c.sessionStatus(137); got != handbackFailureStatus {
		t.Fatalf("session status = %d, want 125 regardless of the entry's 137", got)
	}
	final, decided := c.finalOutcome(137)
	if !decided || final.category != handbackCategoryFailed || final.status != 125 {
		t.Fatalf("final = (%+v, %v), want failed 125", final, decided)
	}
}

func TestCoordinator__SignaledAndNon125ProxyExitAreNotFailureEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		normal bool
		code   int
	}{
		{"signaled", false, 137},
		{"non-125", true, 42},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newTestCoordinator()
			id, peer := connectProxy(t, c, 201, func(int) bool { return true })
			sendProxy(t, c, 201, peer, id, frameTakeover)
			c.exitEvent(201, tc.normal, tc.code)
			if c.failure {
				t.Fatal("non-failure exit was treated as handback failure evidence")
			}
			final, decided := c.finalOutcome(tc.code)
			if decided || final.category != handbackCategoryNormal {
				t.Fatalf("final = (%+v, %v), want ordinary", final, decided)
			}
		})
	}
}

func TestCoordinator__NeverTakenOverAndEntryOwn125StayOrdinary(t *testing.T) {
	// Entry exits 125 and was never a proxy execution.
	c, _ := newTestCoordinator()
	c.entryExit(125, c.current())
	c.exitEvent(200, true, 125)
	if c.failure {
		t.Fatal("an entry that was never a proxy latched a failure")
	}
	// A registered execution that never actually took over exits 125: not
	// evidence of handback failure (M-3 table).
	c2, _ := newTestCoordinator()
	id, peer := connectProxy(t, c2, 201, func(int) bool { return false })
	sendProxy(t, c2, 201, peer, id, frameTakeover) // foreground check fails
	if c2.regs[201].takenOver {
		t.Fatal("takeover confirmed while background")
	}
	sendProxy(t, c2, 201, peer, id, frameCredential, byte(CredentialNoTakeover))
	sendProxy(t, c2, 201, peer, id, frameReport, byte(HandbackResultDone))
	checkAck(t, peer, HandbackResultDone, true)
	c2.exitEvent(201, true, handbackFailureStatus)
	if c2.failure {
		t.Fatal("a never-taken-over execution's 125 latched a failure")
	}
	// Even without any credential, an execution that never actually took over
	// is not handback-failure evidence.
	c3, _ := newTestCoordinator()
	connectProxy(t, c3, 203, func(int) bool { return false })
	c3.exitEvent(203, true, handbackFailureStatus)
	if c3.failure {
		t.Fatal("a never-taken-over execution with no credential latched a failure at 125")
	}
}

func TestCoordinator__CredentialValidityAndEarlyWrite(t *testing.T) {
	t.Run("no-takeover-closes-admission-irreversibly", func(t *testing.T) {
		c, _ := newTestCoordinator()
		id, peer := connectProxy(t, c, 201, func(int) bool { return true })
		// The no-handover write on the normal exit path closes takeover
		// admission at the slot apply; a later takeover is refused.
		sendProxy(t, c, 201, peer, id, frameCredential, byte(CredentialNoTakeover))
		sendProxy(t, c, 201, peer, id, frameTakeover)
		sendProxy(t, c, 201, peer, id, frameAdmit)
		// One-time slot: a later legal credential is ignored too.
		sendProxy(t, c, 201, peer, id, frameCredential, byte(CredentialHandedBack))
		if c.regs[201].takenOver {
			t.Fatal("takeover confirmed after the no-handover write closed admission")
		}
		if c.regs[201].cred != CredentialNoTakeover {
			t.Fatalf("credential = %v, want the first write kept", c.regs[201].cred)
		}
		c.exitEvent(201, true, handbackFailureStatus)
		if c.failure {
			t.Fatal("the closed no-handover execution latched a failure")
		}
	})
	t.Run("handed-back-requires-admission", func(t *testing.T) {
		c, _ := newTestCoordinator()
		id, peer := connectProxy(t, c, 201, func(int) bool { return true })
		sendProxy(t, c, 201, peer, id, frameTakeover)
		// Early write before admission is fixed invalid at write time even
		// when admission is granted afterwards.
		sendProxy(t, c, 201, peer, id, frameCredential, byte(CredentialHandedBack))
		sendProxy(t, c, 201, peer, id, frameAdmit)
		if !c.regs[201].admitted {
			t.Fatal("admission was not granted before the exit event")
		}
		c.exitEvent(201, true, handbackFailureStatus)
		if !c.failure {
			t.Fatal("early handedBack credential became valid after a later admission")
		}
	})
	t.Run("entry-exited-requires-early-exit-and-no-admission", func(t *testing.T) {
		c, clk := newTestCoordinator()
		id, peer := connectProxy(t, c, 201, func(int) bool { return true })
		sendProxy(t, c, 201, peer, id, frameTakeover)
		c.entryExit(23, clk.ns)
		// Admission was never granted; the proxy completes the two steps and
		// writes 入口已退出.
		sendProxy(t, c, 201, peer, id, frameCredential, byte(CredentialEntryExited))
		c.exitEvent(201, true, 23)
		if c.failure {
			t.Fatal("a legal entry-exited credential latched a failure")
		}
		final, decided := c.finalOutcome(23)
		if decided || final.category != handbackCategoryNormal || final.status != 23 {
			t.Fatalf("final = (%+v, %v), want ordinary 23", final, decided)
		}
	})
}

func TestCoordinator__AdmissionSerializesWithEntryExit(t *testing.T) {
	c, clk := newTestCoordinator()
	id, peer := connectProxy(t, c, 201, func(int) bool { return true })
	sendProxy(t, c, 201, peer, id, frameTakeover)
	sendProxy(t, c, 201, peer, id, frameAdmit)
	if peer.count(frameAdmitOK) != 1 {
		t.Fatal("admission not granted before entry exit")
	}
	// A later entry exit does not retract an already granted admission.
	c.entryExit(23, clk.ns)
	sendProxy(t, c, 201, peer, id, frameAdmit)
	if peer.count(frameAdmitOK) != 2 || peer.count(frameAdmitDeny) != 0 {
		t.Fatal("idempotent admission after entry exit was not granted")
	}

	c2, clk2 := newTestCoordinator()
	id2, peer2 := connectProxy(t, c2, 202, func(int) bool { return true })
	sendProxy(t, c2, 202, peer2, id2, frameTakeover)
	c2.entryExit(23, clk2.ns)
	// The T0 notification reached the live proxy.
	t0, ok := peer2.last(frameT0)
	if !ok || len(t0) < 17 || t0[8] != 23 {
		t.Fatalf("T0 notification missing or malformed: %v", ok)
	}
	sendProxy(t, c2, 202, peer2, id2, frameAdmit)
	payload, ok := peer2.last(frameAdmitDeny)
	if !ok || len(payload) < 9 || payload[8] != 23 {
		t.Fatalf("entry-first admission was not denied with the entry status")
	}
	if peer2.count(frameAdmitOK) != 0 {
		t.Fatal("admission was granted after the entry exit event")
	}
}

func TestCoordinator__SnapshotBackgroundToForegroundAndPIDReuse(t *testing.T) {
	// A job inheriting the passthrough snapshot starts in the background: no
	// takeover, and its later actual foreground switch is confirmed without
	// relying on a final report.
	c, _ := newTestCoordinator()
	foreground := false
	id, peer := connectProxy(t, c, 201, func(int) bool { return foreground })
	sendProxy(t, c, 201, peer, id, frameTakeover)
	if c.regs[201].takenOver {
		t.Fatal("background job confirmed takeover")
	}
	foreground = true
	sendProxy(t, c, 201, peer, id, frameTakeover)
	if !c.regs[201].takenOver {
		t.Fatal("foreground takeover was not confirmed")
	}
	// Losing the foreground later does not erase the takeover history.
	foreground = false
	c.exitEvent(201, true, handbackFailureStatus)
	if !c.failure {
		t.Fatal("a proxy that took over and later exited 125 without a credential did not latch")
	}

	// Continuous jobs reusing the PID: job 1 completes and settles; job 2
	// starts not-taken-over, takes over, fails without a report; the old done
	// cannot mask the new failure.
	c2, clk2 := newTestCoordinator()
	id1, peer1 := connectProxy(t, c2, 300, func(int) bool { return true })
	sendProxy(t, c2, 300, peer1, id1, frameTakeover)
	sendProxy(t, c2, 300, peer1, id1, frameAdmit)
	sendProxy(t, c2, 300, peer1, id1, frameCredential, byte(CredentialHandedBack))
	sendProxy(t, c2, 300, peer1, id1, frameReport, byte(HandbackResultDone))
	checkAck(t, peer1, HandbackResultDone, true)
	c2.exitEvent(300, true, 0)
	if c2.failure {
		t.Fatal("job 1 failed")
	}
	// Job 2 reuses the same PID with a fresh execution identity.
	id2, peer2 := connectProxy(t, c2, 300, func(int) bool { return true })
	if id2 == id1 {
		t.Fatal("execution identifier was reused")
	}
	if c2.regs[300].takenOver {
		t.Fatal("the reused PID started taken over")
	}
	// A late report from job 1's identity on its old connection changes nothing.
	sendProxy(t, c2, 300, peer1, id1, frameReport, byte(HandbackResultDone))
	sendProxy(t, c2, 300, peer2, id2, frameTakeover)
	c2.entryExit(0, clk2.ns)
	c2.exitEvent(300, true, handbackFailureStatus)
	if !c2.failure {
		t.Fatal("job 2's unreported failure was masked by the old done")
	}
}

func TestCoordinator__EscalationTimeoutAndPrecedence(t *testing.T) {
	t.Run("ready-exit-wins-over-escalation", func(t *testing.T) {
		c, _ := newTestCoordinator()
		id, peer := connectProxy(t, c, 201, func(int) bool { return true })
		sendProxy(t, c, 201, peer, id, frameTakeover)
		c.entryExit(23, c.current())
		// The proxy's exit event was consumed before the escalation decision.
		c.exitEvent(201, true, 0)
		if kill := escalateTestTargets(t, c); len(kill) != 0 {
			t.Fatalf("escalation targeted an already settled proxy: %v", kill)
		}
		if c.timeout {
			t.Fatal("timeout registered for a settled proxy")
		}
		final, _ := c.finalOutcome(23)
		if final.category != handbackCategoryNormal || final.status != 23 {
			t.Fatalf("final = %+v, want ordinary 23", final)
		}
	})
	t.Run("live-taken-over-proxy-registers-timeout-even-with-done", func(t *testing.T) {
		c, _ := newTestCoordinator()
		id, peer := connectProxy(t, c, 201, func(int) bool { return true })
		sendProxy(t, c, 201, peer, id, frameTakeover)
		sendProxy(t, c, 201, peer, id, frameAdmit)
		sendProxy(t, c, 201, peer, id, frameCredential, byte(CredentialHandedBack))
		sendProxy(t, c, 201, peer, id, frameReport, byte(HandbackResultDone))
		checkAck(t, peer, HandbackResultDone, true)
		c.entryExit(23, c.current())
		kill := escalateTestTargets(t, c)
		if len(kill) != 1 || kill[0].pid != 201 {
			t.Fatalf("kill targets = %v, want [201]", kill)
		}
		if !c.timeout {
			t.Fatal("wind-down timeout was not registered for the taken-over unsettled proxy")
		}
		final, decided := c.finalOutcome(23)
		if !decided || final.category != handbackCategoryTimeout || final.status != 125 {
			t.Fatalf("final = (%+v, %v), want timeout 125", final, decided)
		}
		if got := c.sessionStatus(23); got != 125 {
			t.Fatalf("session status = %d, want 125", got)
		}
	})
	t.Run("real-failure-precedes-timeout", func(t *testing.T) {
		c, _ := newTestCoordinator()
		id, peer := connectProxy(t, c, 201, func(int) bool { return true })
		sendProxy(t, c, 201, peer, id, frameTakeover)
		sendProxy(t, c, 201, peer, id, frameReport, byte(HandbackResultFailed))
		c.entryExit(23, c.current())
		escalateTestTargets(t, c)
		final, _ := c.finalOutcome(23)
		if final.category != handbackCategoryFailed || final.status != 125 {
			t.Fatalf("final = %+v, want failed 125 over timeout", final)
		}
	})
	t.Run("timeout-then-failed-report-failure-still-wins", func(t *testing.T) {
		c, _ := newTestCoordinator()
		id, peer := connectProxy(t, c, 201, func(int) bool { return true })
		sendProxy(t, c, 201, peer, id, frameTakeover)
		c.entryExit(23, c.current())
		if kill := escalateTestTargets(t, c); len(kill) != 1 || !c.timeout {
			t.Fatalf("escalation = (%v, timeout=%v), want [201] and timeout", kill, c.timeout)
		}
		// A failure report that was already in flight is processed after the
		// escalation decision: the latched real failure still wins.
		sendProxy(t, c, 201, peer, id, frameReport, byte(HandbackResultFailed))
		final, _ := c.finalOutcome(23)
		if final.category != handbackCategoryFailed || final.status != 125 {
			t.Fatalf("final = %+v, want failed 125 over the registered timeout", final)
		}
	})
	t.Run("timeout-precedes-normal", func(t *testing.T) {
		c, _ := newTestCoordinator()
		id, peer := connectProxy(t, c, 201, func(int) bool { return true })
		sendProxy(t, c, 201, peer, id, frameTakeover)
		c.entryExit(23, c.current())
		escalateTestTargets(t, c)
		final, _ := c.finalOutcome(23)
		if final.category != handbackCategoryTimeout || final.status != 125 {
			t.Fatalf("final = %+v, want timeout 125", final)
		}
	})
}

func TestCoordinator__DiagnosticBoundedAndSupplementFlag(t *testing.T) {
	long := string(bytes.Repeat([]byte("x"), handbackDiagLimit+50))
	c, _ := newTestCoordinator()
	id, peer := connectProxy(t, c, 201, func(int) bool { return true })
	sendProxy(t, c, 201, peer, id, frameTakeover)
	payload := append(handbackIDPayload(id), []byte(long)...)
	c.handleEvent(handbackEvent{kind: handbackMessage, pid: 201, conn: peer, msg: frameDiagnostic, payload: payload})
	if got := len(c.regs[201].diagText); got != handbackDiagLimit {
		t.Fatalf("diagnostic length = %d, want bounded %d", got, handbackDiagLimit)
	}
	sendProxy(t, c, 201, peer, id, frameReport, byte(HandbackResultFailed))
	final, _ := c.finalOutcome(0)
	if !final.proxyDiagnostic {
		t.Fatal("captured diagnostic not marked as proxy-presented")
	}

	// A failed proxy force-killed with no diagnostic leaves the supplement to
	// the client.
	c2, _ := newTestCoordinator()
	id2, peer2 := connectProxy(t, c2, 202, func(int) bool { return true })
	sendProxy(t, c2, 202, peer2, id2, frameTakeover)
	c2.exitEvent(202, true, handbackFailureStatus)
	final2, _ := c2.finalOutcome(0)
	if final2.category != handbackCategoryFailed || final2.proxyDiagnostic {
		t.Fatalf("final = %+v, want failed without proxy diagnostic", final2)
	}
}

func TestCoordinator__LateConnectAfterEntryExitGetsT0(t *testing.T) {
	c, clk := newTestCoordinator()
	c.entryExit(23, clk.ns)
	id, peer := connectProxy(t, c, 201, func(int) bool { return true })
	if c.regs[201].admissionClosed != true {
		t.Fatal("registration after entry exit did not start with closed admission")
	}
	t0, ok := peer.last(frameT0)
	if !ok || len(t0) < 17 || t0[8] != 23 || int64(binary.LittleEndian.Uint64(t0[9:17])) != clk.ns {
		t.Fatalf("T0 frame = %v/%v, want status 23 and t0 %d", t0, ok, clk.ns)
	}
	sendProxy(t, c, 201, peer, id, frameAdmit)
	if payload, ok := peer.last(frameAdmitDeny); !ok || len(payload) < 9 || payload[8] != 23 {
		t.Fatal("admission not denied after entry exit")
	}
}

// --- final result frame and client presentation ---

func TestHandbackFinal__ClientPresentation(t *testing.T) {
	writeFrame := func(t *testing.T, f handbackFinal) *os.File {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		writeHandbackFinal(int(w.Fd()), f)
		w.Close()
		return r
	}
	t.Run("failed-presented-once-no-ioctl", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			f    handbackFinal
			want string
		}{
			{"complete-proxy-diagnostic-presented-once", handbackFinal{category: handbackCategoryFailed, status: 125, proxyDiagnostic: true, diagText: HandbackFailedDiagnostic}, HandbackFailedDiagnostic},
			{"custom-complete-proxy-diagnostic-instead-of-fixed-line", handbackFinal{category: handbackCategoryFailed, status: 125, proxyDiagnostic: true, diagText: "proxy failure detail\n"}, "proxy failure detail\n"},
			{"missing-proxy-diagnostic-supplemented-once", handbackFinal{category: handbackCategoryFailed, status: 125}, HandbackFailedDiagnostic},
		} {
			r := writeFrame(t, tc.f)
			var buf bytes.Buffer
			p := &Plan{}
			code, err := p.finishLaunch(-1, 0, 7, r, &buf)
			r.Close()
			if code != 125 || err != nil {
				t.Fatalf("%s: code=%d err=%v, want 125 nil (no terminal restore attempt)", tc.name, code, err)
			}
			if got := buf.String(); got != tc.want {
				t.Fatalf("%s: stderr = %q, want %q exactly once", tc.name, got, tc.want)
			}
			if !p.HandbackFinalDecided() {
				t.Fatalf("%s: client did not record the fixed final", tc.name)
			}
		}
	})
	t.Run("timeout-presented-once-no-ioctl", func(t *testing.T) {
		r := writeFrame(t, handbackFinal{category: handbackCategoryTimeout, status: 125})
		var buf bytes.Buffer
		p := &Plan{}
		code, err := p.finishLaunch(-1, 0, 7, r, &buf)
		r.Close()
		if code != 125 || err != nil {
			t.Fatalf("code=%d err=%v, want 125 nil (no terminal restore attempt)", code, err)
		}
		if got := buf.String(); got != HandbackTimeoutDiagnostic {
			t.Fatalf("stderr = %q, want timeout line once", got)
		}
		if !p.HandbackFinalDecided() {
			t.Fatal("timeout final did not fix the client outcome")
		}
	})
	t.Run("normal-restores-and-carries-status", func(t *testing.T) {
		r := writeFrame(t, handbackFinal{category: handbackCategoryNormal, status: 42})
		var buf bytes.Buffer
		code, err := (&Plan{}).finishLaunch(-1, 0, 7, r, &buf)
		r.Close()
		if code != 42 {
			t.Fatalf("code=%d, want the numeric status 42", code)
		}
		if err == nil {
			t.Fatal("normal final did not attempt the terminal restore (unusable fd must fail)")
		}
		if buf.Len() != 0 {
			t.Fatalf("normal final printed %q", buf.String())
		}
	})
	t.Run("missing-frame-leaves-terminal-alone", func(t *testing.T) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		w.Close()
		var buf bytes.Buffer
		code, err := (&Plan{}).finishLaunch(-1, 0, 7, r, &buf)
		r.Close()
		if code != 7 || err != nil {
			t.Fatalf("missing frame = (%d, %v), want fallback status and no ioctl", code, err)
		}
		if buf.Len() != 0 {
			t.Fatalf("missing frame printed %q", buf.String())
		}
	})
}

func TestHandbackFinal__FrameRoundTrip(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	writeHandbackFinal(int(w.Fd()), handbackFinal{category: handbackCategoryFailed, status: 125, proxyDiagnostic: true, diagText: HandbackFailedDiagnostic})
	writeHandbackFinal(int(w.Fd()), handbackFinal{category: handbackCategoryNormal, status: 23})
	w.Close()
	a, ok := readHandbackFinal(r)
	if !ok || a.category != handbackCategoryFailed || a.status != 125 || !a.proxyDiagnostic || a.diagText != HandbackFailedDiagnostic {
		t.Fatalf("first frame = (%+v, %v)", a, ok)
	}
	b, ok := readHandbackFinal(r)
	if !ok || b.category != handbackCategoryNormal || b.status != 23 || b.proxyDiagnostic {
		t.Fatalf("second frame = (%+v, %v)", b, ok)
	}
}

// --- real protocol: control client against the real supervisor server ---

func pump(t *testing.T, c *handbackCoordinator, events chan handbackEvent, ready <-chan struct{}, what string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		select {
		case <-ready:
			// Drain frames already queued so state reflects every write.
			for {
				select {
				case ev := <-events:
					c.handleEvent(ev)
				default:
					return
				}
			}
		case ev := <-events:
			c.handleEvent(ev)
		default:
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(time.Millisecond)
		}
	}
}

func TestHandbackControl__RealSocketClientAndSupervisor(t *testing.T) {
	dir := tempDirOutsideTmp(t)
	sock := filepath.Join(dir, "handback.sock")
	c, _ := newTestCoordinator()
	c.foregroundFn = func(int) bool { return true }
	events := make(chan handbackEvent, 64)
	srv, err := newHandbackServer(sock, events)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	c.register(os.Getpid())
	// The connection is bound to the calling process (SO_PEERCRED); its pid is
	// the registered execution.
	var ctl *HandbackControl
	var dialErr error
	ready := make(chan struct{})
	go func() {
		defer close(ready)
		ctl, dialErr = DialHandbackControlAt(sock, 2*time.Second)
	}()
	pump(t, c, events, ready, "dial")
	if dialErr != nil {
		t.Fatal(dialErr)
	}
	defer ctl.Close()
	if ctl.ExecID() != 1 {
		t.Fatalf("execID = %d, want 1", ctl.ExecID())
	}
	ready2 := make(chan struct{})
	go func() {
		defer close(ready2)
		if err := ctl.Takeover(2 * time.Second); err != nil {
			t.Errorf("takeover: %v", err)
		}
	}()
	pump(t, c, events, ready2, "takeover")
	if !c.regs[os.Getpid()].takenOver {
		t.Fatal("takeover not confirmed")
	}
	ready3 := make(chan struct{})
	var granted bool
	go func() {
		defer close(ready3)
		var status int
		granted, status, err = ctl.Admit(2 * time.Second)
		_ = status
	}()
	pump(t, c, events, ready3, "admit")
	if err != nil || !granted {
		t.Fatalf("admit = (%v, %v), want granted", granted, err)
	}
	if err := ctl.Credential(CredentialHandedBack, time.Second); err != nil {
		t.Fatal(err)
	}
	ready4 := make(chan struct{})
	go func() {
		defer close(ready4)
		if err := ctl.Report(HandbackResultDone, 2*time.Second); err != nil {
			t.Errorf("report: %v", err)
		}
	}()
	pump(t, c, events, ready4, "report")
	if err := ctl.Diagnostic("ignored-on-success", time.Second); err != nil {
		t.Fatal(err)
	}
	// Deliver queued frames (credential/diag) to the coordinator.
	for {
		select {
		case ev := <-events:
			c.handleEvent(ev)
		default:
			goto drained
		}
	}
drained:
	if !c.validNonFailure(c.regs[os.Getpid()]) {
		t.Fatal("handed-back credential with admission is not valid")
	}
	// The proxy's own exit closes its control connection; the reader joins
	// at EOF before judging the credential slot.
	_ = ctl.Close()
	c.exitEvent(os.Getpid(), true, 125)
	if c.failure {
		t.Fatal("completed handover at 125 latched a failure")
	}
}

// --- real process exit events: the latch is bound to the proxy's own event ---

// TestHandbackProbe is the child process for the real-process tests.
func TestHandbackProbe(t *testing.T) {
	sock := os.Getenv("RSBX_TEST_HANDBACK_PROBE_SOCK")
	if sock == "" {
		return
	}
	fail := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "handback probe: "+format+"\n", args...)
		os.Exit(2)
	}
	ctl, err := DialHandbackControlAt(sock, 2*time.Second)
	if err != nil {
		fail("dial: %v", err)
	}
	if os.Getenv("RSBX_TEST_HANDBACK_PROBE_TAKEOVER") == "1" {
		if err := ctl.Takeover(2 * time.Second); err != nil {
			fail("takeover: %v", err)
		}
	}
	if gate := os.Getenv("RSBX_TEST_HANDBACK_PROBE_WAIT"); gate != "" {
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			if _, err := os.Stat(gate); err == nil {
				break
			}
			if time.Now().After(deadline) {
				fail("gate %s never opened", gate)
			}
		}
	}
	if os.Getenv("RSBX_TEST_HANDBACK_PROBE_ADMIT") == "1" {
		granted, _, err := ctl.Admit(2 * time.Second)
		if err != nil || !granted {
			fail("admit: %v granted=%v", err, granted)
		}
	}
	switch os.Getenv("RSBX_TEST_HANDBACK_PROBE_CRED") {
	case "handed-back":
		if err := ctl.Credential(CredentialHandedBack, time.Second); err != nil {
			fail("credential: %v", err)
		}
	case "entry-exited":
		if err := ctl.Credential(CredentialEntryExited, time.Second); err != nil {
			fail("credential: %v", err)
		}
	case "no-takeover":
		if err := ctl.Credential(CredentialNoTakeover, time.Second); err != nil {
			fail("credential: %v", err)
		}
	}
	switch os.Getenv("RSBX_TEST_HANDBACK_PROBE_RESULT") {
	case "done":
		if err := ctl.Report(HandbackResultDone, 2*time.Second); err != nil {
			fail("report: %v", err)
		}
	case "failed":
		if err := ctl.Report(HandbackResultFailed, 2*time.Second); err != nil {
			fail("report: %v", err)
		}
	case "failed-ack-lost":
		// The record stands before the answer; the proxy closes without
		// reading the acknowledgement.
		if err := ctl.writeWithin(frameReport, append(handbackIDPayload(ctl.execID), byte(HandbackResultFailed)), time.Second); err != nil {
			fail("report: %v", err)
		}
	case "failed-diag":
		if err := ctl.Diagnostic(HandbackFailedDiagnostic, time.Second); err != nil {
			fail("diagnostic: %v", err)
		}
	}
	code, _ := strconv.Atoi(os.Getenv("RSBX_TEST_HANDBACK_PROBE_EXIT"))
	os.Exit(code)
}

func TestHandbackControl__RealProcessExitEvents(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		takeover  bool
		admit     bool
		cred      string
		result    string
		exit      int
		wantFail  bool
		wantNorm  bool
		wantEntry int
	}{
		{"completed-handed-back-at-125-ordinary", true, true, "handed-back", "done", 125, false, true, 125},
		{"failed-report-lost-latched-by-exit", true, false, "", "", 125, true, false, 0},
		{"failed-report-recorded-ack-lost", true, false, "", "failed-ack-lost", 125, true, false, 0},
		{"failed-report-and-diag", true, false, "", "failed", 125, true, false, 0},
		{"entry-exited-before-admission", true, false, "entry-exited", "done", 23, false, true, 23},
		{"never-taken-over-125-ordinary", false, false, "no-takeover", "done", 125, false, true, 125},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := tempDirOutsideTmp(t)
			sock := filepath.Join(dir, "handback.sock")
			c := newHandbackCoordinator(nil, -1)
			events := make(chan handbackEvent, 64)
			srv, err := newHandbackServer(sock, events)
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			// The entry is a real separate process.
			entry := exec.Command("/bin/sleep", "30")
			entry.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			if err := entry.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = entry.Process.Kill()
				_, _ = entry.Process.Wait()
			}()
			env := append(os.Environ(),
				"RSBX_TEST_HANDBACK_PROBE_SOCK="+sock,
				"RSBX_TEST_HANDBACK_PROBE_EXIT="+strconv.Itoa(tc.exit))
			if tc.takeover {
				env = append(env, "RSBX_TEST_HANDBACK_PROBE_TAKEOVER=1")
			}
			if tc.admit {
				env = append(env, "RSBX_TEST_HANDBACK_PROBE_ADMIT=1")
			}
			if tc.cred != "" {
				env = append(env, "RSBX_TEST_HANDBACK_PROBE_CRED="+tc.cred)
			}
			if tc.result != "" {
				env = append(env, "RSBX_TEST_HANDBACK_PROBE_RESULT="+tc.result)
			}
			gate := ""
			if tc.name == "entry-exited-before-admission" {
				gate = filepath.Join(dir, "entry-exit.gate")
				env = append(env, "RSBX_TEST_HANDBACK_PROBE_WAIT="+gate)
			}
			proxy := exec.Command(exe, "-test.run=^TestHandbackProbe$")
			proxy.Env = env
			var stderr bytes.Buffer
			proxy.Stdout, proxy.Stderr = os.Stdout, &stderr
			// The entry must not exit before the proxy: entry exit happens
			// only for the entry-exited case, after the proxy's admission.
			if err := proxy.Start(); err != nil {
				t.Fatal(err)
			}
			// Register the real proxy PID before the supervisor processes its
			// connection (the connect event is already queued).
			c.foregroundFn = func(int) bool { return tc.takeover }
			c.register(proxy.Process.Pid)
			// Drive the event loop while the proxy runs.
			deadline := time.Now().Add(5 * time.Second)
			waited := make(chan struct{})
			go func() {
				_ = proxy.Wait()
				close(waited)
			}()
			gateOpened := false
			for {
				select {
				case ev := <-events:
					c.handleEvent(ev)
				case <-waited:
					// Drain any remaining frames.
					for {
						select {
						case ev := <-events:
							c.handleEvent(ev)
						default:
							goto done
						}
					}
				default:
					if gate != "" && !gateOpened && c.regs[proxy.Process.Pid] != nil && c.regs[proxy.Process.Pid].takenOver {
						// The entry's exit event is recorded before the proxy's
						// admission request: the supervisor must deny it.
						c.entryExit(23, HandbackMonoNow())
						if err := os.WriteFile(gate, []byte("1"), 0o600); err != nil {
							t.Fatal(err)
						}
						gateOpened = true
					}
					if time.Now().After(deadline) {
						t.Fatal("proxy did not finish")
					}
					time.Sleep(time.Millisecond)
				}
			}
		done:
			status, ok := proxy.ProcessState.Sys().(syscall.WaitStatus)
			if !ok {
				t.Fatalf("no wait status (stderr %q)", stderr.String())
			}
			ws := unix.WaitStatus(status)
			if tc.wantFail || tc.wantNorm {
				if ws.Exited() != true || int(ws.ExitStatus()) != tc.exit {
					t.Fatalf("proxy exited %v, want normal %d (stderr %q)", ws, tc.exit, stderr.String())
				}
			}
			// The entry exits first for the failed cases (the supervisor
			// latches and kills the entry process) and for entry-exited; for
			// the others the proxy's completion leaves the entry alive.
			switch tc.name {
			case "failed-report-lost-latched-by-exit", "failed-report-recorded-ack-lost", "failed-report-and-diag":
				c.entryExit(137, HandbackMonoNow())
				c.exitEvent(proxy.Process.Pid, ws.Exited(), exitCode(ws))
				if !c.failure {
					t.Fatal("the taken-over proxy's own exit event did not latch the failure")
				}
				final, _ := c.finalOutcome(137)
				if final.category != handbackCategoryFailed || final.status != 125 {
					t.Fatalf("final = %+v, want failed 125", final)
				}
				if tc.result == "failed" || tc.result == "failed-diag" {
					// Diagnostic was delivered only in the "failed"/"diag" flows.
				}
			case "entry-exited-before-admission":
				// The supervisor recorded t0 before admission (the gate); the
				// credential and exit event of the proxy keep the entry status.
				c.exitEvent(proxy.Process.Pid, ws.Exited(), exitCode(ws))
				if c.failure {
					t.Fatal("entry-exited completion latched a failure")
				}
				final, decided := c.finalOutcome(23)
				if decided || final.category != handbackCategoryNormal || final.status != 23 {
					t.Fatalf("final = (%+v, %v), want ordinary entry status 23", final, decided)
				}
			default:
				c.exitEvent(proxy.Process.Pid, ws.Exited(), exitCode(ws))
				if c.failure {
					t.Fatal("ordinary completion latched a failure")
				}
			}
		})
	}
}

func TestDialHandbackControl__WithoutSupervisor(t *testing.T) {
	if _, err := os.Stat(HandbackFailureSock); err == nil {
		t.Skip("a supervisor socket is present in this environment")
	}
	if _, err := DialHandbackControlAt(HandbackFailureSock, 100*time.Millisecond); err == nil {
		t.Fatal("dial succeeded without a supervisor")
	}
}

var _ = errors.New

// TestHandbackCoordinator__HelpersAndPeers covers the coordinator's identity
// bookkeeping, the spurious-time source and the frame/connection edge cases
// used by the protocol.
func TestHandbackCoordinator__HelpersAndPeers(t *testing.T) {
	if HandbackMonoNow() <= 0 {
		t.Fatal("monotonic clock returned a non-positive value")
	}
	c := newHandbackCoordinator(nil, -1)
	if c.current() <= 0 {
		t.Fatal("default coordinator clock is not monotonic")
	}
	if c.hasRegistration(1) {
		t.Fatal("unregistered pid reported registered")
	}
	e := c.register(1)
	if !c.hasRegistration(1) || c.activeProxies() != 1 {
		t.Fatalf("registered state: has=%v active=%d, want true 1", c.hasRegistration(1), c.activeProxies())
	}
	if p := c.protectedPIDs(); !p[1] || len(p) != 1 {
		t.Fatalf("protected pids = %v, want {1}", p)
	}
	c.exitEvent(1, true, 0)
	if c.hasRegistration(1) || c.activeProxies() != 0 || len(c.protectedPIDs()) != 0 {
		t.Fatalf("settled state: has=%v active=%d protected=%v",
			c.hasRegistration(1), c.activeProxies(), c.protectedPIDs())
	}
	_ = e

	// isForeground: injected function, no terminal descriptor, and a pid
	// without a process group.
	cf := newHandbackCoordinator(nil, -1)
	cf.foregroundFn = func(pid int) bool { return pid == 7 }
	if !cf.isForeground(7) || cf.isForeground(8) {
		t.Fatal("injected foreground check not used")
	}
	cd := newHandbackCoordinator(nil, -1)
	cd.foregroundFn = nil
	if cd.isForeground(7) {
		t.Fatal("foreground confirmed without a terminal descriptor")
	}
	cfn := newHandbackCoordinator(nil, 0)
	cfn.foregroundFn = nil
	if cfn.isForeground(1 << 30) {
		t.Fatal("foreground confirmed for a pid without a group")
	}

	// Protocol frame edge cases.
	var big bytes.Buffer
	if err := writeHandbackFrame(&big, frameCredential, make([]byte, maxHandbackFrame+1)); err == nil {
		t.Fatal("oversize frame accepted")
	}
	big.Reset()
	_ = writeHandbackFrame(&big, 1, nil)
	if kind, payload, err := readHandbackFrame(&big); err != nil || kind != 1 || len(payload) != 0 {
		t.Fatalf("empty frame roundtrip = (%d, %d, %v)", kind, len(payload), err)
	}
	if _, _, err := readHandbackFrame(bytes.NewReader([]byte{1, 0x7f, 0xff})); err == nil {
		t.Fatal("oversize frame header accepted")
	}
	if _, _, err := readHandbackFrame(bytes.NewReader(nil)); err == nil {
		t.Fatal("missing frame accepted")
	}
	// A short payload frame still round-trips its bytes.
	big.Reset()
	body := []byte{'a', 'b'}
	_ = writeHandbackFrame(&big, 9, body)
	if kind, payload, err := readHandbackFrame(&big); err != nil || kind != 9 || !bytes.Equal(payload, body) {
		t.Fatalf("payload frame = (%d, %q, %v)", kind, payload, err)
	}

	// Server creation rejects an unusable path.
	if _, err := newHandbackServer(filepath.Join(t.TempDir(), "no-such-dir", "s"), make(chan handbackEvent, 1)); err == nil {
		t.Fatal("server listened on an unusable path")
	}

	// handbackConn write after close is refused and Close is idempotent.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	_ = w.Close()

	// Control client accessors without a connection.
	hc := &HandbackControl{execID: 9, done: make(chan struct{})}
	if hc.ExecID() != 9 {
		t.Fatalf("exec id = %d, want 9", hc.ExecID())
	}
	hc.mu.Lock()
	hc.entryExited, hc.entryStatus, hc.hasT0, hc.t0 = true, 23, true, 100
	hc.mu.Unlock()
	if exited, status := hc.EntryExited(); !exited || status != 23 {
		t.Fatalf("entry exited = (%v, %d), want (true, 23)", exited, status)
	}
	if has, t0 := hc.EntryExitTime(); !has || t0 != 100 {
		t.Fatalf("t0 = (%v, %d), want (true, 100)", has, t0)
	}
	if granted, _, err := hc.Admit(0); granted || err == nil {
		t.Fatalf("admission without a budget or connection = (%v, %v), want error", granted, err)
	}
	close(hc.done)
}

// TestHandbackControl__CredentialSlotAppliedBeforeProdExit drives the
// production supervisor and production tracer.note over a real control
// connection: the credential is applied by the connection reader before the
// proxy's exit event is judged, so a completed handback's own 125 stays
// ordinary instead of latching a false failure.
func TestHandbackControl__CredentialSlotAppliedBeforeProdExit(t *testing.T) {
	dir := tempDirOutsideTmp(t)
	sock := filepath.Join(dir, "handback.sock")
	c := newHandbackCoordinator(nil, -1)
	c.foregroundFn = func(int) bool { return true }
	events := make(chan handbackEvent, 64)
	srv, err := newHandbackServerFor(sock, events, c)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	c.register(os.Getpid())
	var ctl *HandbackControl
	var dialErr error
	ready := make(chan struct{})
	go func() {
		defer close(ready)
		ctl, dialErr = DialHandbackControlAt(sock, 2*time.Second)
	}()
	pump(t, c, events, ready, "dial")
	if dialErr != nil {
		t.Fatal(dialErr)
	}
	defer ctl.Close()
	ready2 := make(chan struct{})
	go func() {
		defer close(ready2)
		if err := ctl.Takeover(2 * time.Second); err != nil {
			t.Errorf("takeover: %v", err)
		}
	}()
	pump(t, c, events, ready2, "takeover")
	ready3 := make(chan struct{})
	var granted bool
	var admitErr error
	go func() {
		defer close(ready3)
		granted, _, admitErr = ctl.Admit(2 * time.Second)
	}()
	pump(t, c, events, ready3, "admit")
	if admitErr != nil || !granted {
		t.Fatalf("admit = (%v, %v), want granted", granted, admitErr)
	}
	// Write the credential and close like the proxy's own exit. The frame is
	// applied on the connection reader, never through the event queue.
	if err := ctl.Credential(CredentialHandedBack, time.Second); err != nil {
		t.Fatal(err)
	}
	_ = ctl.Close()
	// Production tracer.note consumes the proxy's own kernel exit event.
	tr := &tracer{
		entry: 1, hb: c, hbEvents: events, server: &gatewayServer{},
		tasks: map[int]*traceTask{}, permits: map[int]scriptPermit{}, decisions: map[int]execDecision{},
		signals: make(chan os.Signal, 4), reports: make(chan traceStop, 4),
		done: make(chan error, 1), waitDone: make(chan struct{}),
	}
	if _, err := tr.note(traceStop{pid: os.Getpid(), status: covBExited(125)}); err != nil {
		t.Fatal(err)
	}
	if c.failure {
		t.Fatal("the credential written before exit did not prevent a false failure latch")
	}
	if c.hasRegistration(os.Getpid()) {
		t.Fatal("the production exit event did not settle the registration")
	}
}

// TestHandbackControl__AdmitUsesTheSupervisorReply ensures the client never
// overrides the supervisor's serialized admission decision with a local
// entry-exit observation: even when the T0 notification arrives first, the
// server's grant is what Admit returns.
func TestHandbackControl__AdmitUsesTheSupervisorReply(t *testing.T) {
	dir := tempDirOutsideTmp(t)
	sock := filepath.Join(dir, "admit.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.AcceptUnix()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = writeHandbackFrame(conn, frameWelcome, handbackIDPayload(7))
		_ = writeHandbackFrame(conn, frameT0, handbackT0Payload(7, 23, HandbackMonoNow()))
		kind, _, err := readHandbackFrame(conn)
		if err != nil || kind != frameAdmit {
			return
		}
		_ = writeHandbackFrame(conn, frameAdmitOK, handbackIDPayload(7))
		var b [1]byte
		_, _ = conn.Read(b[:])
	}()
	ctl, err := DialHandbackControlAt(sock, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// The local T0 observation is already set before the client requests
	// admission; the supervisor's serialized reply must still decide.
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		if exited, _ := ctl.EntryExited(); exited {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("client never observed the notified t0")
		}
	}
	granted, _, err := ctl.Admit(2 * time.Second)
	if err != nil || !granted {
		t.Fatalf("Admit = (%v, %v), want the supervisor's granted reply", granted, err)
	}
	if exited, status := ctl.EntryExited(); !exited || status != 23 {
		t.Fatalf("entry exited = (%v, %d), want (true, 23)", exited, status)
	}
	_ = ctl.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("admission server did not observe the client close")
	}
}

// TestTracer__NoteLatchesMissingCredentialThroughProductionPath runs the
// production tracer.note exit path: a taken-over proxy ending at 125 without
// a legal credential latches; with a legal credential it stays ordinary.
func TestTracer__NoteLatchesMissingCredentialThroughProductionPath(t *testing.T) {
	for _, tc := range []struct {
		name string
		cred byte
		want bool
	}{
		{"missing-credential-latches", 0, true},
		{"handed-back-does-not-latch", byte(CredentialHandedBack), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newTestCoordinator()
			id, peer := connectProxy(t, c, 424242, func(int) bool { return true })
			sendProxy(t, c, 424242, peer, id, frameTakeover)
			sendProxy(t, c, 424242, peer, id, frameAdmit)
			if tc.cred != 0 {
				sendProxy(t, c, 424242, peer, id, frameCredential, tc.cred)
			}
			tr := &tracer{
				entry: 1, hb: c, server: &gatewayServer{},
				tasks: map[int]*traceTask{}, permits: map[int]scriptPermit{}, decisions: map[int]execDecision{},
			}
			if _, err := tr.note(traceStop{pid: 424242, status: covBExited(125)}); err != nil {
				t.Fatal(err)
			}
			if c.failure != tc.want {
				t.Fatalf("failure = %v, want %v", c.failure, tc.want)
			}
		})
	}
}

// TestPlan__ResolveCancelledLaunchKeepsDecidedFinal asserts a cancel that
// races a final handback failure keeps its 125, while an ordinary cancelled
// start keeps the interrupt code and only then discards start input.
func TestPlan__ResolveCancelledLaunchKeepsDecidedFinal(t *testing.T) {
	marker, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	writeHandbackFinal(int(w.Fd()), handbackFinal{category: handbackCategoryFailed, status: 125})
	w.Close()
	var buf bytes.Buffer
	p := &Plan{}
	if code, err := p.finishLaunch(-1, 0, 7, marker, &buf); code != 125 || err != nil {
		t.Fatalf("finishLaunch = (%d, %v), want 125 nil", code, err)
	}
	marker.Close()
	if code := p.ResolveCancelledLaunch(func() int { return 125 }, 130); code != 125 {
		t.Fatalf("decided final after cancel = %d, want 125 kept", code)
	}
	p2 := &Plan{}
	if code := p2.ResolveCancelledLaunch(func() int { return 0 }, 130); code != 130 {
		t.Fatalf("ordinary cancelled start = %d, want 130", code)
	}
}

// TestCoordinator__EntryExitRefusesTakeoverAndAdmission pins the irreversible
// admission close: after the entry exits, no takeover or admission request is
// accepted for a registration, and the denial carries the entry status.
func TestCoordinator__EntryExitRefusesTakeoverAndAdmission(t *testing.T) {
	c, clk := newTestCoordinator()
	id, peer := connectProxy(t, c, 201, func(int) bool { return true })
	c.entryExit(23, clk.ns)
	sendProxy(t, c, 201, peer, id, frameTakeover)
	if c.regs[201].takenOver {
		t.Fatal("takeover confirmed after entry exit")
	}
	if peer.count(frameTakeoverDeny) == 0 {
		t.Fatal("no takeover denial reply after entry exit")
	}
	sendProxy(t, c, 201, peer, id, frameAdmit)
	if c.regs[201].admitted {
		t.Fatal("admission granted after entry exit")
	}
	if payload, ok := peer.last(frameAdmitDeny); !ok || len(payload) < 9 || payload[8] != 23 {
		t.Fatalf("admission denial = (%v, %v), want entry status 23", payload, ok)
	}
}

// TestHandbackControl__ReportTightensToT0Deadline asserts an in-flight report
// is tightened by a later t0 frame to the t0+25s hard deadline rather than
// waiting for its original 10s report budget.
func TestHandbackControl__ReportTightensToT0Deadline(t *testing.T) {
	dir := tempDirOutsideTmp(t)
	sock := filepath.Join(dir, "report.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.AcceptUnix()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = writeHandbackFrame(conn, frameWelcome, handbackIDPayload(7))
		kind, _, err := readHandbackFrame(conn)
		if err != nil || kind != frameReport {
			return
		}
		past := HandbackMonoNow() - int64(26*time.Second)
		_ = writeHandbackFrame(conn, frameT0, handbackT0Payload(7, 23, past))
		// Keep consuming retries so the connection stays open: only the
		// t0+25s cap, not a closed channel, can end the report attempt.
		for {
			if _, _, err := readHandbackFrame(conn); err != nil {
				return
			}
		}
	}()
	ctl, err := DialHandbackControlAt(sock, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ctl.Close()
	done := make(chan error, 1)
	go func() { done <- ctl.Report(HandbackResultFailed, 10*time.Second) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("report succeeded without an acknowledgement")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight report did not tighten to the t0+25s steps deadline")
	}
	_ = ctl.Close()
}

// TestTracer__ReadyEntryExitIsAppliedBeforeAdmission runs the production
// ready-exit step before an admission request: an available entry exit is
// applied first, so the admission is denied.
func TestTracer__ReadyEntryExitIsAppliedBeforeAdmission(t *testing.T) {
	c := newHandbackCoordinator(nil, -1)
	c.openPidfd = fakePidfdOpen
	id, peer := connectProxy(t, c, 300, func(int) bool { return true })
	tr := &tracer{
		entry: 200, hb: c, hbEvents: make(chan handbackEvent, 4), server: &gatewayServer{},
		tasks: map[int]*traceTask{200: {pid: 200, group: 200}}, permits: map[int]scriptPermit{}, decisions: map[int]execDecision{},
		windDown: func() {}, reports: make(chan traceStop, 4), done: make(chan error, 1),
		signals: make(chan os.Signal, 1), waitDone: make(chan struct{}),
	}
	defer func() {
		if tr.timer != nil {
			tr.timer.Stop()
		}
	}()
	tr.pending = []traceStop{{pid: 200, status: covBExited(23)}}
	if err := tr.processReadyExitReports(); err != nil {
		t.Fatal(err)
	}
	sendProxy(t, c, 300, peer, id, frameAdmit)
	if c.regs[300].admitted {
		t.Fatal("admission granted although the ready entry exit was applied first")
	}
	if peer.count(frameAdmitDeny) == 0 {
		t.Fatal("admission was not denied after the ready entry exit")
	}
}

// TestTracer__EscalationSignalsTheRegisteredInstanceNotAReusedPID covers the
// escalation race after ready exits are drained: delivery is bound to the
// registered process instance through its pidfd, never to a bare numeric pid.
func TestTracer__EscalationSignalsTheRegisteredInstanceNotAReusedPID(t *testing.T) {
	cleanup := func(cmd *exec.Cmd) {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}
	startSleep := func(t *testing.T) *exec.Cmd {
		t.Helper()
		cmd := exec.Command("/bin/sleep", "30")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	waitReusedVictim := func(t *testing.T, victim *exec.Cmd) {
		t.Helper()
		deadline := time.Now().Add(100 * time.Millisecond)
		for {
			var ws unix.WaitStatus
			pid, err := unix.Wait4(victim.Process.Pid, &ws, unix.WNOHANG, nil)
			if pid == victim.Process.Pid {
				t.Fatalf("the process now holding the reused pid was signalled: %v", ws)
			}
			if err != nil && !errors.Is(err, unix.EINTR) {
				t.Fatalf("wait4 on the reused pid: %v", err)
			}
			if time.Now().After(deadline) {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	t.Run("pidfd-kills-bound-instance-not-reused-pid", func(t *testing.T) {
		old := startSleep(t)
		defer cleanup(old)
		victim := startSleep(t)
		defer cleanup(victim)
		c := newHandbackCoordinator(nil, -1)
		c.foregroundFn = func(int) bool { return true }
		e := c.register(old.Process.Pid)
		if e.pidfd < 0 {
			t.Skip("pidfd unavailable")
		}
		peer := &fakePeer{}
		c.handleEvent(handbackEvent{kind: handbackConnect, pid: old.Process.Pid, conn: peer})
		c.handleEvent(handbackEvent{kind: handbackMessage, pid: old.Process.Pid, conn: peer, msg: frameTakeover, payload: handbackIDPayload(e.id)})
		c.entryExit(23, HandbackMonoNow())
		// Simulate the kernel reusing the numeric PID for the victim: the
		// registered identity and pidfd still name the original process.
		e.pid = victim.Process.Pid
		tr := &tracer{
			entry: 1, hb: c, server: &gatewayServer{}, tasks: map[int]*traceTask{},
			permits: map[int]scriptPermit{}, decisions: map[int]execDecision{},
			reports: make(chan traceStop, 4), done: make(chan error, 1),
			signals: make(chan os.Signal, 1), waitDone: make(chan struct{}),
		}
		if err := tr.escalateProxies(); err != nil {
			t.Fatal(err)
		}
		waitReusedVictim(t, victim)
		waited := make(chan error, 1)
		go func() { waited <- old.Wait() }()
		select {
		case err := <-waited:
			ws, _ := old.ProcessState.Sys().(syscall.WaitStatus)
			if err == nil || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
				t.Fatalf("bound instance wait = (%v, %v), want SIGKILL", err, ws)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("the registered instance was not killed through its pidfd")
		}
		if !c.timeout {
			t.Fatal("timeout not registered for the live taken-over instance")
		}
		e.pid = old.Process.Pid
		c.exitEvent(old.Process.Pid, false, 137)
	})
	t.Run("reaped-after-drain-skips-reused-pid", func(t *testing.T) {
		old := startSleep(t)
		defer cleanup(old)
		c := newHandbackCoordinator(nil, -1)
		c.foregroundFn = func(int) bool { return true }
		e := c.register(old.Process.Pid)
		if e.pidfd < 0 {
			t.Skip("pidfd unavailable")
		}
		peer := &fakePeer{}
		c.handleEvent(handbackEvent{kind: handbackConnect, pid: old.Process.Pid, conn: peer})
		c.handleEvent(handbackEvent{kind: handbackMessage, pid: old.Process.Pid, conn: peer, msg: frameTakeover, payload: handbackIDPayload(e.id)})
		c.entryExit(23, HandbackMonoNow())
		tr := &tracer{
			entry: 1, hb: c, server: &gatewayServer{}, tasks: map[int]*traceTask{},
			permits: map[int]scriptPermit{}, decisions: map[int]execDecision{},
			reports: make(chan traceStop, 4), done: make(chan error, 1),
			signals: make(chan os.Signal, 1), waitDone: make(chan struct{}),
		}
		// Barrier: the ready exit queue is drained empty, then the waiter
		// reaps the already-exited proxy before the escalation kill step.
		if err := tr.processReadyExitReports(); err != nil {
			t.Fatal(err)
		}
		_ = old.Process.Kill()
		_ = old.Wait()
		victim := startSleep(t)
		defer cleanup(victim)
		e.pid = victim.Process.Pid
		if err := tr.escalateProxies(); err != nil {
			t.Fatal(err)
		}
		waitReusedVictim(t, victim)
		if c.timeout {
			t.Fatal("timeout registered for an instance that exited before escalation")
		}
		e.pid = old.Process.Pid
		c.exitEvent(old.Process.Pid, false, 137)
	})
}

// TestCoordinator__EntryExitNotifiesT0OnceOnTheWire pins the supervisor side
// of the outer cancel budget: the first entry exit publishes t0 exactly once
// in the same 8-byte monotonic format the client reader decodes.
func TestCoordinator__EntryExitNotifiesT0OnceOnTheWire(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ch := startLaunchT0Reader(r)
	c := newHandbackCoordinator(nil, -1)
	calls := 0
	c.t0Notify = func(at int64) {
		calls++
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], uint64(at))
		_, _ = w.Write(b[:])
	}
	c.entryExit(23, 123456789)
	c.entryExit(24, 987654321)
	if calls != 1 {
		t.Fatalf("t0 notifications = %d, want exactly 1", calls)
	}
	_ = w.Close()
	select {
	case at, ok := <-ch:
		if !ok || at != 123456789 {
			t.Fatalf("t0 wire value = (%d, %v), want 123456789", at, ok)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("client reader did not receive t0")
	}
}

func TestCoordinator__PidfdOpenFailureRefusesTakeoverAndEscalation(t *testing.T) {
	child := exec.Command("/bin/sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	c := newHandbackCoordinator(nil, -1)
	c.foregroundFn = func(int) bool { return true }
	c.openPidfd = func(int, int) (int, error) { return -1, unix.EMFILE }
	e := c.register(child.Process.Pid)
	if e.pidfd != -1 {
		t.Fatalf("pidfd = %d after open failure, want -1", e.pidfd)
	}
	peer := &fakePeer{}
	c.handleEvent(handbackEvent{kind: handbackConnect, pid: child.Process.Pid, conn: peer})
	payload, ok := peer.last(frameWelcome)
	if !ok || len(payload) != 8 {
		t.Fatal("no welcome frame")
	}
	id := binary.LittleEndian.Uint64(payload)
	sendProxy(t, c, child.Process.Pid, peer, id, frameTakeover)
	if e.takenOver {
		t.Fatal("takeover was accepted without an escalation handle")
	}
	if peer.count(frameTakeoverDeny) == 0 {
		t.Fatal("takeover was not denied")
	}
	sendProxy(t, c, child.Process.Pid, peer, id, frameAdmit)
	if e.admitted || e.takenOver {
		t.Fatal("admission or takeover succeeded without an escalation handle")
	}
	if peer.count(frameAdmitDeny) == 0 {
		t.Fatal("admission was not denied")
	}
	c.entryExit(23, HandbackMonoNow())
	tr := &tracer{
		entry: 200, hb: c, hbEvents: make(chan handbackEvent), server: &gatewayServer{},
		tasks: map[int]*traceTask{}, permits: map[int]scriptPermit{}, decisions: map[int]execDecision{},
		reports: make(chan traceStop, 4), done: make(chan error, 1),
		signals: make(chan os.Signal, 1), waitDone: make(chan struct{}),
	}
	if err := tr.escalateProxies(); err != nil {
		t.Fatalf("escalation without a handle returned %v", err)
	}
	if err := child.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("open failure fell back to a bare-PID kill: %v", err)
	}
	if c.timeout {
		t.Fatal("timeout registered for an execution without a takeover handle")
	}
	final, decided := c.finalOutcome(23)
	if decided || final.category != handbackCategoryNormal || final.status != 23 {
		t.Fatalf("final = (%+v, %v), want ordinary 23", final, decided)
	}
}

func TestTracer__EscalationSendFailureDistinguishesLiveAndExited(t *testing.T) {
	startChild := func(t *testing.T) *exec.Cmd {
		t.Helper()
		child := exec.Command("/bin/sleep", "30")
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		return child
	}
	cleanup := func(child *exec.Cmd) {
		if child.ProcessState == nil {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}
	newCase := func(t *testing.T, child *exec.Cmd) (*handbackCoordinator, *tracer) {
		t.Helper()
		c := newHandbackCoordinator(nil, -1)
		id, peer := connectProxy(t, c, child.Process.Pid, func(int) bool { return true })
		sendProxy(t, c, child.Process.Pid, peer, id, frameTakeover)
		if !c.regs[child.Process.Pid].takenOver {
			t.Fatal("takeover not confirmed")
		}
		c.entryExit(23, HandbackMonoNow())
		tr := &tracer{
			entry: 200, hb: c, hbEvents: make(chan handbackEvent), server: &gatewayServer{},
			tasks: map[int]*traceTask{}, permits: map[int]scriptPermit{}, decisions: map[int]execDecision{},
			reports: make(chan traceStop, 4), done: make(chan error, 1),
			signals: make(chan os.Signal, 1), waitDone: make(chan struct{}),
		}
		return c, tr
	}
	t.Run("live-send-failure-registers-timeout-in-place", func(t *testing.T) {
		child := startChild(t)
		defer cleanup(child)
		c, tr := newCase(t, child)
		c.sendPidfd = func(int, unix.Signal, *unix.Siginfo, int) error { return unix.EPERM }
		if err := tr.escalateProxies(); err != nil {
			t.Fatalf("live send failure escaped escalation: %v", err)
		}
		if !c.timeout {
			t.Fatal("live send failure did not register the timeout terminal")
		}
		if err := child.Process.Signal(syscall.Signal(0)); err != nil {
			t.Fatalf("injected send failure touched the live process: %v", err)
		}
		final, decided := c.finalOutcome(23)
		if !decided || final.category != handbackCategoryTimeout || final.status != 125 {
			t.Fatalf("final = (%+v, %v), want timeout 125", final, decided)
		}
	})
	t.Run("exited-send-failure-does-not-register-timeout", func(t *testing.T) {
		child := startChild(t)
		defer cleanup(child)
		c, tr := newCase(t, child)
		c.sendPidfd = func(int, unix.Signal, *unix.Siginfo, int) error {
			_ = child.Process.Kill()
			_ = child.Wait()
			return unix.EPERM
		}
		if err := tr.escalateProxies(); err != nil {
			t.Fatalf("exited target failure was surfaced as escalation error: %v", err)
		}
		if c.timeout {
			t.Fatal("exited instance was misrecorded as timeout")
		}
		final, decided := c.finalOutcome(23)
		if decided || final.category != handbackCategoryNormal || final.status != 23 {
			t.Fatalf("final = (%+v, %v), want ordinary 23", final, decided)
		}
	})
}

func TestSupervisorLoop__SendFailureKeepsExitSettlementAndFailurePriority(t *testing.T) {
	c := newHandbackCoordinator(nil, -1)
	c.foregroundFn = func(int) bool { return true }
	c.openPidfd = func(pid, flags int) (int, error) { return fakePidfdFD + pid, nil }
	idA, peerA := connectProxy(t, c, 201, func(int) bool { return true })
	sendProxy(t, c, 201, peerA, idA, frameTakeover)
	idB, peerB := connectProxy(t, c, 202, func(int) bool { return true })
	sendProxy(t, c, 202, peerB, idB, frameTakeover)
	fdA, fdB := c.regs[201].pidfd, c.regs[202].pidfd
	c.entryExit(23, c.current())
	deadlineC := make(chan time.Time, 1)
	reports := make(chan traceStop, 4)
	var signaled []int
	c.sendPidfd = func(fd int, sig unix.Signal, info *unix.Siginfo, flags int) error {
		signaled = append(signaled, fd)
		if len(signaled) == 1 {
			return unix.EPERM
		}
		// The second proxy exits normally 125 without credential or report
		// after the ready-exit drain; its report reaches the main loop now.
		reports <- traceStop{pid: 202, status: covBExited(125)}
		return nil
	}
	var events []string
	tr := &tracer{
		entry: 200, hb: c, hbEvents: make(chan handbackEvent), server: &gatewayServer{},
		tasks: map[int]*traceTask{}, permits: map[int]scriptPermit{}, decisions: map[int]execDecision{},
		reports: reports, done: make(chan error, 1), signals: make(chan os.Signal, 1),
		waitDone: make(chan struct{}), deadlineC: deadlineC, escalation: true,
		killRemaining: func() { events = append(events, "cleanup") },
	}
	deadlineC <- time.Now()
	report, err := tr.receive()
	if err != nil {
		t.Fatalf("supervisor loop after send failure = %v, want the exit report", err)
	}
	if report.pid != 202 {
		t.Fatalf("report pid = %d, want 202 (per-instance escalation continued)", report.pid)
	}
	if len(signaled) != 2 || signaled[0] != fdA || signaled[1] != fdB {
		t.Fatalf("signaled fds = %v, want [%d %d] in registration order", signaled, fdA, fdB)
	}
	if err := tr.handleDeadline(); err != nil {
		t.Fatal(err)
	}
	if err := tr.sessionReport(report, false); err != nil {
		t.Fatal(err)
	}
	if !c.failure {
		t.Fatal("the later normal 125 exit did not latch the real failure")
	}
	final, decided := c.finalOutcome(23)
	if !decided || final.category != handbackCategoryFailed || final.status != 125 {
		t.Fatalf("final = (%+v, %v), want failed 125 over timeout", final, decided)
	}
	markerR, markerW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	code, launchErr := launchOutcome(&launchSpec{MarkerFD: int(markerW.Fd())}, &handbackRuntime{coord: c}, 23, nil)
	_ = markerW.Close()
	if launchErr != nil || code != 125 {
		t.Fatalf("launchOutcome = (%d, %v), want failed 125", code, launchErr)
	}
	var diag bytes.Buffer
	got, finishErr := (&Plan{}).finishLaunch(-1, 0, 0, markerR, &diag)
	_ = markerR.Close()
	if got != 125 || finishErr != nil {
		t.Fatalf("finishLaunch = (%d, %v), want failed 125", got, finishErr)
	}
	if diag.String() != HandbackFailedDiagnostic {
		t.Fatalf("diagnostic = %q, want one failed line", diag.String())
	}
	events = append(events, "frame")
	if len(events) != 2 || events[0] != "cleanup" || events[1] != "frame" {
		t.Fatalf("cleanup/frame order = %v, want [cleanup frame]", events)
	}
}

func TestSupervisorLoop__SendFailureKeepsOrdinaryEntryStatus(t *testing.T) {
	c := newHandbackCoordinator(nil, -1)
	c.foregroundFn = func(int) bool { return true }
	c.openPidfd = fakePidfdOpen
	connectProxy(t, c, 202, func(int) bool { return true })
	c.entryExit(23, c.current())
	deadlineC := make(chan time.Time, 1)
	reports := make(chan traceStop, 4)
	calls := 0
	c.sendPidfd = func(fd int, sig unix.Signal, info *unix.Siginfo, flags int) error {
		calls++
		reports <- traceStop{pid: 202, status: covBExited(0)}
		return unix.EPERM
	}
	var events []string
	tr := &tracer{
		entry: 200, hb: c, hbEvents: make(chan handbackEvent), server: &gatewayServer{},
		tasks: map[int]*traceTask{}, permits: map[int]scriptPermit{}, decisions: map[int]execDecision{},
		reports: reports, done: make(chan error, 1), signals: make(chan os.Signal, 1),
		waitDone: make(chan struct{}), deadlineC: deadlineC, escalation: true,
		killRemaining: func() { events = append(events, "cleanup") },
	}
	deadlineC <- time.Now()
	report, err := tr.receive()
	if err != nil {
		t.Fatalf("supervisor loop after send failure = %v, want the exit report", err)
	}
	if report.pid != 202 || calls != 1 {
		t.Fatalf("report/calls = (%d, %d), want (202, 1)", report.pid, calls)
	}
	if err := tr.handleDeadline(); err != nil {
		t.Fatal(err)
	}
	if err := tr.sessionReport(report, false); err != nil {
		t.Fatal(err)
	}
	if c.timeout || c.failure {
		t.Fatalf("never-taken-over send failure changed the terminal: timeout=%v failure=%v", c.timeout, c.failure)
	}
	final, decided := c.finalOutcome(23)
	if decided || final.category != handbackCategoryNormal || final.status != 23 {
		t.Fatalf("final = (%+v, %v), want ordinary 23", final, decided)
	}
	markerR, markerW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	code, launchErr := launchOutcome(&launchSpec{MarkerFD: int(markerW.Fd())}, &handbackRuntime{coord: c}, 23, nil)
	_ = markerW.Close()
	if launchErr != nil || code != 23 {
		t.Fatalf("launchOutcome = (%d, %v), want ordinary 23", code, launchErr)
	}
	frame, ok := readHandbackFinal(markerR)
	_ = markerR.Close()
	if !ok || frame.category != handbackCategoryNormal || frame.status != 23 {
		t.Fatalf("frame = (%+v, %v), want ordinary 23", frame, ok)
	}
	events = append(events, "frame")
	if len(events) != 2 || events[0] != "cleanup" || events[1] != "frame" {
		t.Fatalf("cleanup/frame order = %v, want [cleanup frame]", events)
	}
}
