package daemon

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"rsbx/internal/proto"
)

// runClient drives one exec session over a pipe pair and returns the frames
// the daemon sends, in order. onReady runs once TReady arrives, so a test can
// act on a started child without competing for the read side.
func runClient(t *testing.T, req *proto.ExecReq, onReady func(d net.Conn)) ([]proto.Frame, error) {
	t.Helper()
	c, d := net.Pipe()
	defer c.Close()
	defer d.Close()
	done := make(chan []proto.Frame, 1)
	go func() {
		var frames []proto.Frame
		for {
			f, err := proto.ReadFrame(d)
			if err != nil {
				done <- frames
				return
			}
			frames = append(frames, f)
			if f.Type == proto.TReady && onReady != nil {
				// Write from a separate goroutine: the pipe is synchronous, so
				// writing here would deadlock against this reader.
				go onReady(d)
			}
			if f.Type == proto.TExit {
				done <- frames
				return
			}
		}
	}()
	errc := make(chan error, 1)
	go func() {
		if err := proto.WriteFrame(d, proto.TExec, req.Encode()); err != nil {
			errc <- err
		}
	}()
	(&Server{}).ServeConn(c)
	frames := <-done
	select {
	case err := <-errc:
		return frames, err
	default:
		return frames, nil
	}
}

func exitStatus(frames []proto.Frame) (int, bool) {
	for _, f := range frames {
		if f.Type == proto.TExit {
			return proto.ParseExit(f.Payload), true
		}
	}
	return 0, false
}

func frameType(frames []proto.Frame, typ byte) bool {
	for _, f := range frames {
		if f.Type == typ {
			return true
		}
	}
	return false
}

func sigFrame(sig syscall.Signal) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(int32(sig)))
	return b[:]
}

// A non-TTY child must report its real exit status. The old daemon never
// waited on the child, so /bin/true returned 127.
func TestExecNonTTYCommand__ReportsRealExitStatus(t *testing.T) {
	frames, err := runClient(t, &proto.ExecReq{
		Target: "/bin/sh",
		Argv:   []string{"/bin/sh", "-c", "exit 42"},
	}, nil)
	if err != nil {
		t.Fatalf("session error: %v", err)
	}
	code, ok := exitStatus(frames)
	if !ok || code != 42 {
		t.Fatalf("exit status = %d (found=%v), want 42", code, ok)
	}
}

// The daemon must forward the environment byte-exact, including empty: a
// request with zero env entries means the child really runs with no
// environment at all, never "inherit the daemon's". exec.Cmd treats a nil Env
// as inheritance, so an earlier build passed the decoded nil through and the
// child silently saw the daemon's variables. The child is a real program that
// prints exactly what it received; with the bug, RSBX_TEST_ENV_MARKER (set via
// the isolated t.Setenv marker) would appear in its output.
func TestExecWithEmptyEnv__ChildSeesNoEnvironment(t *testing.T) {
	t.Setenv("RSBX_TEST_ENV_MARKER", "leaked-from-daemon")
	envBin, err := exec.LookPath("env")
	if err != nil {
		t.Fatalf("env program unavailable, cannot verify environment boundary: %v", err)
	}
	frames, err := runClient(t, &proto.ExecReq{
		Target: envBin,
		Argv:   []string{envBin},
		Env:    []string{},
	}, nil)
	if err != nil {
		t.Fatalf("session error: %v", err)
	}
	var output strings.Builder
	for _, frame := range frames {
		if frame.Type == proto.TStdout {
			output.Write(frame.Payload)
		}
	}
	if got := output.String(); got != "" {
		t.Fatalf("child saw environment entries, want exactly empty: %q", got)
	}
	code, ok := exitStatus(frames)
	if !ok || code != 0 {
		t.Fatalf("env exit status = %d (found=%v), want 0", code, ok)
	}
	// The complement: provided entries are forwarded exactly, nothing added.
	frames, err = runClient(t, &proto.ExecReq{
		Target: envBin,
		Argv:   []string{envBin},
		Env:    []string{"RSBX_TEST_ENV_MARKER=explicit-value"},
	}, nil)
	if err != nil {
		t.Fatalf("session error: %v", err)
	}
	output.Reset()
	for _, frame := range frames {
		if frame.Type == proto.TStdout {
			output.Write(frame.Payload)
		}
	}
	if got := output.String(); got != "RSBX_TEST_ENV_MARKER=explicit-value\n" {
		t.Fatalf("child environment = %q, want exactly the one provided entry", got)
	}
	if code, ok := exitStatus(frames); !ok || code != 0 {
		t.Fatalf("env exit status = %d (found=%v), want 0", code, ok)
	}
}

func TestExecWithCustomArgvZero__TargetDoesNotReplaceIt(t *testing.T) {
	frames, err := runClient(t, &proto.ExecReq{
		Target: "/bin/sh",
		Argv:   []string{"custom-shell-name", "-c", "printf '%s' \"$0\""},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	for _, frame := range frames {
		if frame.Type == proto.TStdout {
			output.Write(frame.Payload)
		}
	}
	code, ok := exitStatus(frames)
	if !ok || code != 0 || output.String() != "custom-shell-name" {
		t.Fatalf("target/argv[0] conflated: exit=%d found=%v stdout=%q", code, ok, output.String())
	}
}

// A signal is decoded and delivered to the child's process group, so a TERM
// the shell traps surfaces as that shell's exit code.
func TestSigTermWhileChildTraps__ReachesProcessGroupAndExits7(t *testing.T) {
	// TReady only means the process started; the trap is installed slightly
	// later. The child writes a file once its handler is live, so the signal
	// below is never a race against shell startup.
	ready := filepath.Join(t.TempDir(), "ready")
	script := "trap 'exit 7' TERM; : > " + ready + "; while :; do :; done"
	frames, err := runClient(t, &proto.ExecReq{
		Target: "/bin/sh",
		Argv:   []string{"/bin/sh", "-c", script},
	}, func(d net.Conn) {
		deadline := time.Now().Add(5 * time.Second)
		for {
			if _, err := os.Stat(ready); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Errorf("child never installed its TERM trap")
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		proto.WriteFrame(d, proto.TSig, sigFrame(syscall.SIGTERM))
	})
	if err != nil {
		t.Fatalf("session error: %v", err)
	}
	code, ok := exitStatus(frames)
	if !ok || code != 7 {
		t.Fatalf("exit status = %d (found=%v), want 7 (trapped TERM)", code, ok)
	}
}

// Dropping the connection cancels the child: nothing outlives the session.
func TestClientDisconnect__KillsChildProcess(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	c, d := net.Pipe()
	go func() {
		defer c.Close()
		req := &proto.ExecReq{
			Target: "/bin/sh",
			Argv:   []string{"/bin/sh", "-c", "echo $$ > " + pidFile + "; sleep 60"},
		}
		proto.WriteFrame(d, proto.TExec, req.Encode())
		// Wait for TReady, then the child has written its pid soon after.
		for {
			f, err := proto.ReadFrame(d)
			if err != nil {
				return
			}
			if f.Type == proto.TReady {
				break
			}
		}
		for range 200 {
			if _, err := os.Stat(pidFile); err == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		c.Close() // client hangs up
	}()
	(&Server{}).ServeConn(c) // returns when the daemon notices the hangup

	pidBytes, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read pid file: %v", err)
	}
	var pid int
	for _, ch := range pidBytes {
		if ch < '0' || ch > '9' {
			break
		}
		pid = pid*10 + int(ch-'0')
	}
	if pid == 0 {
		t.Fatalf("child pid not captured from %s", pidFile)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); err == syscall.ESRCH {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("child %d survived the disconnect", pid)
}

// A missing requested cwd fails the session instead of silently falling back
// to a guessed directory.
func TestExecWithMissingCwd__ReturnsErrorFrameAnd127(t *testing.T) {
	frames, err := runClient(t, &proto.ExecReq{
		Target: "/bin/true",
		Argv:   []string{"/bin/true"},
		Dir:    filepath.Join(t.TempDir(), "does-not-exist"),
	}, nil)
	if err != nil {
		t.Fatalf("session error: %v", err)
	}
	if !frameType(frames, proto.TErr) {
		t.Fatalf("expected TErr for a missing cwd, got %v", frames)
	}
	code, ok := exitStatus(frames)
	if !ok || code != 127 {
		t.Fatalf("exit = %d (found=%v), want 127", code, ok)
	}
}

// A TTY child that exits naturally reports its real status instead of hanging
// on the open pty.
func TestTTYChildNaturalExit__ReportsRealStatus(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a real pseudo-terminal is not a unit test")
	}
	frames, err := runClient(t, &proto.ExecReq{
		Target: "/bin/sh",
		Argv:   []string{"/bin/sh", "-c", "exit 5"},
		TTY:    true,
		Rows:   24,
		Cols:   80,
	}, nil)
	if err != nil {
		t.Fatalf("session error: %v", err)
	}
	code, ok := exitStatus(frames)
	if !ok || code != 5 {
		t.Fatalf("tty exit status = %d (found=%v), want 5", code, ok)
	}
}

// The tail of stdout and stderr must survive the child's exit. The daemon
// hands the child plain pipes and drains them to EOF before reporting the
// exit status, so buffered output is flushed rather than discarded with the
// pipe readers at Wait time.
func TestCommandWithLargeOutput__StreamTailsSurviveChildExit(t *testing.T) {
	const n = 2000
	frames, err := runClient(t, &proto.ExecReq{
		Target: "/bin/sh",
		Argv: []string{"/bin/sh", "-c",
			"i=0; while [ $i -lt " + strconv.Itoa(n) + " ]; do echo out$i; echo err$i >&2; i=$((i+1)); done"},
	}, nil)
	if err != nil {
		t.Fatalf("session error: %v", err)
	}
	var gotOut, gotErr []byte
	for _, f := range frames {
		switch f.Type {
		case proto.TStdout:
			gotOut = append(gotOut, f.Payload...)
		case proto.TStderr:
			gotErr = append(gotErr, f.Payload...)
		}
	}
	// The last lines of both streams are the ones the old StdoutPipe/Wait
	// order dropped: Wait closed the readers while data was still buffered.
	wantLastOut := "out" + strconv.Itoa(n-1)
	wantLastErr := "err" + strconv.Itoa(n-1)
	if !strings.Contains(string(gotOut), wantLastOut) {
		t.Fatalf("stdout tail lost: %q not in last 200 bytes %q", wantLastOut, tailOf(gotOut, 200))
	}
	if !strings.Contains(string(gotErr), wantLastErr) {
		t.Fatalf("stderr tail lost: %q not in last 200 bytes %q", wantLastErr, tailOf(gotErr, 200))
	}
	if gotLines := strings.Count(string(gotOut), "\n"); gotLines != n {
		t.Fatalf("stdout lines = %d, want %d", gotLines, n)
	}
	if gotLines := strings.Count(string(gotErr), "\n"); gotLines != n {
		t.Fatalf("stderr lines = %d, want %d", gotLines, n)
	}
}

func tailOf(b []byte, n int) string {
	if len(b) > n {
		b = b[len(b)-n:]
	}
	return string(b)
}

// --- daemon live-upgrade lifecycle (M-4, C-25…C-28) ---

func upgradeTestSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "rsbxdlife")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "d.sock")
}

func upgradeTestCandidate(t *testing.T, mode string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "rsbxdcand")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "candidate.sh")
	var script string
	switch mode {
	case "sleep":
		script = "#!/bin/sh\nif [ \"$1\" = \"-handover-probe\" ]; then echo '{\"protocol\":1,\"version\":\"candidate-test\"}'; exit 0; fi\nexec sleep 30\n"
	case "exit":
		script = "#!/bin/sh\nif [ \"$1\" = \"-handover-probe\" ]; then echo '{\"protocol\":1,\"version\":\"candidate-test\"}'; exit 0; fi\nexit 0\n"
	case "wrong-protocol":
		script = "#!/bin/sh\nif [ \"$1\" = \"-handover-probe\" ]; then echo '{\"protocol\":99,\"version\":\"candidate-test\"}'; exit 0; fi\nexit 0\n"
	case "not-rsbxd":
		script = "#!/bin/sh\necho not-a-daemon; exit 0\n"
	default:
		t.Fatalf("unknown candidate mode %q", mode)
	}
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func startUpgradeTestLifecycle(t *testing.T, opts UnixOptions) (*lifecycle, <-chan error) {
	t.Helper()
	if opts.Socket == "" {
		opts.Socket = upgradeTestSocket(t)
	}
	if opts.Version == "" {
		opts.Version = "old-test"
	}
	if opts.Deadline <= 0 {
		opts.Deadline = 3 * time.Second
	}
	l := newLifecycle(opts)
	done := make(chan error, 1)
	go func() { done <- l.runOrdinary() }()
	t.Cleanup(func() {
		l.candMu.Lock()
		cand := l.cand
		l.candMu.Unlock()
		if cand != nil && cand.Process != nil {
			_ = cand.Process.Kill()
		}
		l.retire()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("daemon lifecycle did not stop")
		}
	})
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(l.control); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("control socket %s never appeared", l.control)
		}
		time.Sleep(2 * time.Millisecond)
	}
	return l, done
}

func waitUpgradeAttempt(t *testing.T, store *recordStore, id string, what string, cond func(*UpgradeAttempt) bool) *UpgradeAttempt {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		a, err := store.readAttempt(id)
		if err == nil && a != nil && cond(a) {
			return a
		}
		if time.Now().After(deadline) {
			t.Fatalf("attempt %s never reached %s (last %+v, err %v)", id, what, a, err)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func waitConnCount(t *testing.T, l *lifecycle, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if got := l.tracker.count(); got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("tracked connections = %d, want %d", l.tracker.count(), want)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func waitStartedCandidate(t *testing.T, l *lifecycle) *os.Process {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		l.candMu.Lock()
		cmd := l.cand
		l.candMu.Unlock()
		if cmd != nil && cmd.Process != nil {
			return cmd.Process
		}
		if time.Now().After(deadline) {
			t.Fatal("candidate process never started")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func waitProcessGone(t *testing.T, pid int, what string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if err := unix.Kill(pid, 0); errors.Is(err, unix.ESRCH) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s pid %d was not reclaimed", what, pid)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestUpgradeRecord__CandidateReadyGrantsNoReceivingRightBeforeTransfer(t *testing.T) {
	socket := upgradeTestSocket(t)
	store := newRecordStore(socket, nil)
	t0 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)

	a, err := store.startAttempt("g-old", "old", "cand", "/abs/candidate", t0)
	if err != nil {
		t.Fatal(err)
	}
	if a.Phase != PhasePreparing || a.ReceiverGeneration != "g-old" || a.TransferPoint != 0 {
		t.Fatalf("initial attempt = %+v", a)
	}
	store.now = func() time.Time { return t0.Add(time.Second) }
	if err := store.tryTransfer(a.ID, t0.Add(UpgradeDeadline)); !errors.Is(err, errNotReady) {
		t.Fatalf("transfer before readiness = %v, want not-ready", err)
	}
	if err := store.markCandidateReady(a.ID, a.CandidateGeneration, "cand", HandoverProtocol, 0, "", t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := store.markAcceptStopped(a.ID, 0, t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	stopped, _ := store.readAttempt(a.ID)
	if stopped.ReceiverGeneration != ReceiverNone || stopped.Phase != PhaseStopped {
		t.Fatalf("stopped attempt = %+v, want no receiver", stopped)
	}
	store.now = func() time.Time { return t0.Add(2 * time.Second) }
	if err := store.tryTransfer(a.ID, t0.Add(UpgradeDeadline)); err != nil {
		t.Fatal(err)
	}
	transferred, _ := store.readAttempt(a.ID)
	if transferred.TransferPoint == 0 || transferred.ReceiverGeneration != a.CandidateGeneration || transferred.Phase != PhaseTakeoverPending {
		t.Fatalf("transferred attempt = %+v", transferred)
	}
	if err := store.markReceiverAccepting(a.ID, a.CandidateGeneration, t0.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	draining, _ := store.readAttempt(a.ID)
	if !draining.ReceiverAccepting || draining.Phase != PhaseDraining {
		t.Fatalf("accepting attempt = %+v", draining)
	}
}

func TestUpgradeRecord__RevokedAttemptCannotBeRevivedByLateMessages(t *testing.T) {
	store := newRecordStore(upgradeTestSocket(t), nil)
	t0 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	a, err := store.startAttempt("g-old", "old", "cand", "/abs/candidate", t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.revokeAttempt(a.ID, "start", "candidate died", t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := store.markCandidateReady(a.ID, a.CandidateGeneration, "cand", HandoverProtocol, 0, "", t0.Add(2*time.Second)); !errors.Is(err, errAttemptClosed) {
		t.Fatalf("late ready = %v, want closed", err)
	}
	store.now = func() time.Time { return t0.Add(2 * time.Second) }
	if err := store.tryTransfer(a.ID, t0.Add(UpgradeDeadline)); !errors.Is(err, errAttemptClosed) {
		t.Fatalf("late transfer = %v, want closed", err)
	}
	if err := store.revokeAttempt(a.ID, "other", "second reason", t0.Add(3*time.Second)); err != nil {
		t.Fatalf("second revoke = %v", err)
	}
	got, _ := store.readAttempt(a.ID)
	if got.Phase != PhaseRevoked || got.ReceiverGeneration != "g-old" || got.FailureStage != "start" || got.FailureReason != "candidate died" {
		t.Fatalf("revoked attempt = %+v, want first reason and old receiver restored", got)
	}
}

func TestUpgradeRecord__DeadlineBoundaryDecidesTransferVersusRevoke(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	deadline := t0.Add(UpgradeDeadline)

	readyAndStopped := func(t *testing.T) (*recordStore, UpgradeAttempt) {
		t.Helper()
		clock := t0
		store := newRecordStore(upgradeTestSocket(t), func() time.Time { return clock })
		a, err := store.startAttempt("g-old", "old", "cand", "/abs/candidate", t0)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.markCandidateReady(a.ID, a.CandidateGeneration, "cand", HandoverProtocol, 0, "", t0.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := store.markAcceptStopped(a.ID, 0, t0.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		store.now = func() time.Time {
			got := clock
			clock = clock.Add(time.Nanosecond)
			return got
		}
		return store, a
	}

	store, a := readyAndStopped(t)
	store.now = func() time.Time { return deadline.Add(-time.Nanosecond) }
	if err := store.tryTransfer(a.ID, deadline); err != nil {
		t.Fatalf("transfer just before deadline = %v, want success", err)
	}

	store2, b := readyAndStopped(t)
	store2.now = func() time.Time { return deadline }
	if err := store2.tryTransfer(b.ID, deadline); !errors.Is(err, errDeadlineReached) {
		t.Fatalf("transfer at deadline = %v, want deadline rejection", err)
	}
	got, _ := store2.readAttempt(b.ID)
	if got.Phase != PhaseRevoked || got.FailureStage != "deadline" || got.ReceiverGeneration != "g-old" || got.AcceptStopped {
		t.Fatalf("attempt at deadline = %+v, want revoked with old receiver", got)
	}
	store2.now = func() time.Time { return deadline.Add(-time.Second) }
	if err := store2.tryTransfer(b.ID, deadline); !errors.Is(err, errAttemptClosed) {
		t.Fatalf("late transfer after deadline revoke = %v, want closed", err)
	}
}

func TestUpgradeRecord__TransferIsFinalAgainstRevokeAndRetransfer(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	store := newRecordStore(upgradeTestSocket(t), func() time.Time { return t0 })
	a, err := store.startAttempt("g-old", "old", "cand", "/abs/candidate", t0)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.markCandidateReady(a.ID, a.CandidateGeneration, "cand", HandoverProtocol, 0, "", t0)
	_ = store.markAcceptStopped(a.ID, 0, t0)
	if err := store.tryTransfer(a.ID, t0.Add(UpgradeDeadline)); err != nil {
		t.Fatal(err)
	}
	before, _ := store.readAttempt(a.ID)

	if err := store.revokeAttempt(a.ID, "late", "late revoke", t0.Add(time.Second)); !errors.Is(err, errAlreadyTransferred) {
		t.Fatalf("revoke after transfer = %v, want already-transferred", err)
	}
	store.now = func() time.Time { return t0.Add(2 * time.Second) }
	if err := store.tryTransfer(a.ID, t0.Add(UpgradeDeadline)); !errors.Is(err, errAlreadyTransferred) {
		t.Fatalf("duplicate transfer = %v, want already-transferred", err)
	}
	after, _ := store.readAttempt(a.ID)
	if after.ReceiverGeneration != a.CandidateGeneration || after.TransferPoint != before.TransferPoint {
		t.Fatalf("transfer ownership changed: before %+v after %+v", before, after)
	}
}

func TestUpgradeRecord__SecondAttemptBusyUntilOldExitsOrAttemptRevoked(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	store := newRecordStore(upgradeTestSocket(t), func() time.Time { return t0 })
	a, err := store.startAttempt("g1", "old", "cand", "/abs/candidate", t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.startAttempt("g1", "old", "cand", "/abs/candidate", t0); !errors.Is(err, errAttemptBusy) {
		t.Fatalf("second upgrade while preparing = %v, want busy", err)
	}
	if err := store.revokeAttempt(a.ID, "start", "failed", t0); err != nil {
		t.Fatal(err)
	}
	b, err := store.startAttempt("g1", "old", "cand", "/abs/candidate", t0.Add(time.Second))
	if err != nil {
		t.Fatalf("retry after revoke = %v", err)
	}
	if b.ID == a.ID || b.CandidateGeneration == a.CandidateGeneration {
		t.Fatalf("identifiers reused: first %+v second %+v", a, b)
	}
	_ = store.markCandidateReady(b.ID, b.CandidateGeneration, "cand", HandoverProtocol, 0, "", t0)
	_ = store.markAcceptStopped(b.ID, 0, t0)
	if err := store.tryTransfer(b.ID, t0.Add(UpgradeDeadline)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.startAttempt(b.CandidateGeneration, "cand", "next", "/abs/next", t0); !errors.Is(err, errAttemptBusy) {
		t.Fatalf("upgrade while takeover pending = %v, want busy", err)
	}
	if err := store.markReceiverAccepting(b.ID, b.CandidateGeneration, t0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.completeAttempt(b.ID, EndNatural, t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.startAttempt(b.CandidateGeneration, "cand", "next", "/abs/next", t0.Add(2*time.Second)); err != nil {
		t.Fatalf("rollback attempt after drain = %v", err)
	}
}

func TestUpgradeRecord__ForceDrainAcceptsOnlyDrainingOldGeneration(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	store := newRecordStore(upgradeTestSocket(t), func() time.Time { return t0 })
	a, err := store.startAttempt("g-old", "old", "cand", "/abs/candidate", t0)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.markCandidateReady(a.ID, a.CandidateGeneration, "cand", HandoverProtocol, 0, "", t0)
	_ = store.markAcceptStopped(a.ID, 1, t0)
	if _, err := store.beginForce(a.ID, "g-old", t0); !errors.Is(err, errStaleGeneration) {
		t.Fatalf("force before transfer = %v, want stale", err)
	}
	if err := store.tryTransfer(a.ID, t0.Add(UpgradeDeadline)); err != nil {
		t.Fatal(err)
	}
	_ = store.markReceiverAccepting(a.ID, a.CandidateGeneration, t0)
	if _, err := store.beginForce(a.ID, a.CandidateGeneration, t0); !errors.Is(err, errCurrentReceiver) {
		t.Fatalf("force on current receiver = %v, want current-receiver", err)
	}
	if _, err := store.beginForce(a.ID, "g-unknown", t0); !errors.Is(err, errWrongGeneration) {
		t.Fatalf("force on unknown generation = %v, want wrong-generation", err)
	}
	forced, err := store.beginForce(a.ID, "g-old", t0)
	if err != nil || !forced.Forced {
		t.Fatalf("force on draining old generation = %+v, %v", forced, err)
	}
	done, _, err := store.completeAttempt(a.ID, EndNatural, t0.Add(time.Second))
	if err != nil || done.EndMethod != EndForced || !done.OldExited {
		t.Fatalf("forced completion = %+v, %v", done, err)
	}
	if _, err := store.beginForce(a.ID, "g-old", t0.Add(2*time.Second)); !errors.Is(err, errStaleGeneration) {
		t.Fatalf("force after old exit = %v, want stale", err)
	}
}

func TestUpgradeRecord__ReceiverFailureKeepsLostReceiverDistinctFromNone(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	store := newRecordStore(upgradeTestSocket(t), func() time.Time { return t0 })
	a, err := store.startAttempt("g-old", "old", "cand", "/abs/candidate", t0)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.markCandidateReady(a.ID, a.CandidateGeneration, "cand", HandoverProtocol, 0, "", t0)
	_ = store.markAcceptStopped(a.ID, 1, t0)
	if err := store.tryTransfer(a.ID, t0.Add(UpgradeDeadline)); err != nil {
		t.Fatal(err)
	}
	_ = store.markReceiverAccepting(a.ID, a.CandidateGeneration, t0)
	if _, err := store.markReceiverFailed(a.ID, "exited", t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	failed, _ := store.readAttempt(a.ID)
	if failed.Phase != PhaseFailed || failed.ReceiverGeneration != ReceiverNone || failed.FailureStage != "receiver" {
		t.Fatalf("receiver failure = %+v", failed)
	}
	done, _, err := store.completeAttempt(a.ID, EndNatural, t0.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if done.Phase != PhaseFailed || !done.OldExited || done.ReceiverGeneration != ReceiverNone {
		t.Fatalf("completed after receiver failure = %+v, want failed phase and no receiver", done)
	}
}

func TestUpgradeRecord__OldExitAndActivationOrderingsKeepTakeoverOutcome(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	ready := func(t *testing.T) (*recordStore, UpgradeAttempt) {
		t.Helper()
		store := newRecordStore(upgradeTestSocket(t), func() time.Time { return t0 })
		a, err := store.startAttempt("g-old", "old", "cand", "/abs/candidate", t0)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.markCandidateReady(a.ID, a.CandidateGeneration, "cand", HandoverProtocol, 0, "", t0); err != nil {
			t.Fatal(err)
		}
		if err := store.markAcceptStopped(a.ID, 0, t0); err != nil {
			t.Fatal(err)
		}
		if err := store.tryTransfer(a.ID, t0.Add(UpgradeDeadline)); err != nil {
			t.Fatal(err)
		}
		return store, a
	}

	t.Run("drain then activate", func(t *testing.T) {
		store, a := ready(t)
		done, changed, err := store.completeAttempt(a.ID, EndNatural, t0.Add(time.Second))
		if err != nil || !changed {
			t.Fatalf("completeAttempt = %v, changed=%v", err, changed)
		}
		if !done.OldExited || done.Phase != PhaseTakeoverPending || done.ReceiverAccepting {
			t.Fatalf("drain before activation = %+v, want pending takeover without a receiver confirmation", done)
		}
		if err := store.markReceiverAccepting(a.ID, a.CandidateGeneration, t0.Add(2*time.Second)); err != nil {
			t.Fatalf("late valid receiver confirmation = %v", err)
		}
		got, err := store.readAttempt(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Phase != PhaseCompleted || !got.ReceiverAccepting || !got.OldExited {
			t.Fatalf("drain then activate = %+v, want completed with receiver accepting", got)
		}
	})

	t.Run("activate then drain", func(t *testing.T) {
		store, a := ready(t)
		if err := store.markReceiverAccepting(a.ID, a.CandidateGeneration, t0.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		done, _, err := store.completeAttempt(a.ID, EndNatural, t0.Add(2*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if done.Phase != PhaseCompleted || !done.ReceiverAccepting || !done.OldExited {
			t.Fatalf("activate then drain = %+v, want completed with confirmed receiver preserved", done)
		}
	})
}

func TestUpgradeRecord__DeadlineReadInsideRecordLock(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	deadline := t0.Add(UpgradeDeadline)
	setup := func(t *testing.T) (*recordStore, UpgradeAttempt, *time.Time, *sync.Mutex) {
		t.Helper()
		clock := t0
		var mu sync.Mutex
		store := newRecordStore(upgradeTestSocket(t), func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return clock
		})
		a, err := store.startAttempt("g-old", "old", "cand", "/abs/candidate", t0)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.markCandidateReady(a.ID, a.CandidateGeneration, "cand", HandoverProtocol, 0, "", t0); err != nil {
			t.Fatal(err)
		}
		if err := store.markAcceptStopped(a.ID, 0, t0); err != nil {
			t.Fatal(err)
		}
		return store, a, &clock, &mu
	}

	t.Run("lock wait crosses deadline", func(t *testing.T) {
		store, a, clock, mu := setup(t)
		entered := make(chan struct{})
		store.beforeLock = func() { close(entered) }
		lock, err := os.OpenFile(store.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- store.tryTransfer(a.ID, deadline) }()
		<-entered
		store.beforeLock = nil
		mu.Lock()
		*clock = deadline.Add(time.Second)
		mu.Unlock()
		if err := unix.Flock(int(lock.Fd()), unix.LOCK_UN); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, errDeadlineReached) {
			t.Fatalf("transfer after lock wait crossed deadline = %v, want deadline rejection", err)
		}
		got, err := store.readAttempt(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.TransferPoint != 0 || got.Phase != PhaseRevoked || got.FailureStage != "deadline" ||
			got.ReceiverGeneration != "g-old" || got.AcceptStopped {
			t.Fatalf("contended deadline attempt = %+v, want revoked with no transfer", got)
		}
		if err := store.markReceiverAccepting(a.ID, a.CandidateGeneration, deadline); err == nil {
			t.Fatal("candidate retained a receiving right after deadline revocation")
		}
	})

	t.Run("lock wait stays before deadline", func(t *testing.T) {
		store, a, clock, mu := setup(t)
		entered := make(chan struct{})
		store.beforeLock = func() { close(entered) }
		mu.Lock()
		*clock = deadline.Add(-time.Nanosecond)
		mu.Unlock()
		lock, err := os.OpenFile(store.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- store.tryTransfer(a.ID, deadline) }()
		<-entered
		store.beforeLock = nil
		if err := unix.Flock(int(lock.Fd()), unix.LOCK_UN); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatalf("transfer before deadline under contention = %v, want success", err)
		}
		got, _ := store.readAttempt(a.ID)
		if got.TransferPoint == 0 || got.Phase != PhaseTakeoverPending {
			t.Fatalf("pre-deadline transfer = %+v", got)
		}
		if err := store.revokeAttempt(a.ID, "late", "late revoke", t0); !errors.Is(err, errAlreadyTransferred) {
			t.Fatalf("revoke after pre-deadline transfer = %v, want already transferred", err)
		}
	})
}

func TestUpgradeRecord__ReceiverLivenessReconciledOnlyForCurrentReceiver(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	pid := os.Getpid()
	start, err := processStartTime(pid)
	if err != nil {
		t.Fatalf("processStartTime(%d) = %v", pid, err)
	}
	prepared := func(t *testing.T) (*recordStore, UpgradeAttempt) {
		t.Helper()
		store := newRecordStore(upgradeTestSocket(t), func() time.Time { return t0 })
		a, err := store.startAttempt("g-old", "old", "cand", "/abs/candidate", t0)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.markCandidateReady(a.ID, a.CandidateGeneration, "cand", HandoverProtocol, pid, start, t0); err != nil {
			t.Fatal(err)
		}
		if err := store.markAcceptStopped(a.ID, 0, t0); err != nil {
			t.Fatal(err)
		}
		if err := store.tryTransfer(a.ID, t0.Add(UpgradeDeadline)); err != nil {
			t.Fatal(err)
		}
		return store, a
	}
	markDead := func(t *testing.T, store *recordStore, id string) {
		t.Helper()
		if err := store.update(func(rec *lifecycleRecord) error {
			rec.attempt(id).CandidateStart = "not-this-process-start"
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("live receiver stays completed", func(t *testing.T) {
		store, a := prepared(t)
		if err := store.markReceiverAccepting(a.ID, a.CandidateGeneration, t0.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.completeAttempt(a.ID, EndNatural, t0.Add(2*time.Second)); err != nil {
			t.Fatal(err)
		}
		got, err := store.readAttemptReconciled(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Phase != PhaseCompleted || !got.OldExited || !got.ReceiverAccepting {
			t.Fatalf("reconciled live receiver = %+v", got)
		}
	})

	t.Run("receiver exited after old exit", func(t *testing.T) {
		store, a := prepared(t)
		if err := store.markReceiverAccepting(a.ID, a.CandidateGeneration, t0.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.completeAttempt(a.ID, EndNatural, t0.Add(2*time.Second)); err != nil {
			t.Fatal(err)
		}
		markDead(t, store, a.ID)
		got, err := store.readAttemptReconciled(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Phase != PhaseFailed || got.ReceiverGeneration != ReceiverNone || got.FailureStage != "receiver" ||
			got.ReceiverAccepting || !got.OldExited {
			t.Fatalf("reconciled dead receiver = %+v, want failed with no receiver", got)
		}
	})

	t.Run("receiver died before confirming after old exit", func(t *testing.T) {
		store, a := prepared(t)
		if _, _, err := store.completeAttempt(a.ID, EndNatural, t0.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		markDead(t, store, a.ID)
		got, err := store.readAttemptReconciled(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Phase != PhaseFailed || got.ReceiverGeneration != ReceiverNone || !got.OldExited {
			t.Fatalf("reconciled dead unconfirmed receiver = %+v", got)
		}
	})

	t.Run("superseded attempt keeps its result", func(t *testing.T) {
		store, a := prepared(t)
		if err := store.markReceiverAccepting(a.ID, a.CandidateGeneration, t0.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.completeAttempt(a.ID, EndNatural, t0.Add(2*time.Second)); err != nil {
			t.Fatal(err)
		}
		markDead(t, store, a.ID)
		b, err := store.startAttempt(a.CandidateGeneration, "cand", "next", "/abs/next", t0.Add(3*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if err := store.markCandidateReady(b.ID, b.CandidateGeneration, "next", HandoverProtocol, pid, start, t0.Add(3*time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := store.markAcceptStopped(b.ID, 0, t0.Add(3*time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := store.tryTransfer(b.ID, t0.Add(3*time.Second).Add(UpgradeDeadline)); err != nil {
			t.Fatal(err)
		}
		got, err := store.readAttemptReconciled(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Phase != PhaseCompleted || !got.OldExited || got.ReceiverGeneration != a.CandidateGeneration {
			t.Fatalf("superseded attempt changed to %+v", got)
		}
	})
}

func TestUpgradeRecord__ReconcileRechecksReceiverUnderRecordLock(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	pid := os.Getpid()
	start, err := processStartTime(pid)
	if err != nil {
		t.Fatalf("processStartTime(%d) = %v", pid, err)
	}
	setup := func(t *testing.T) (*recordStore, UpgradeAttempt) {
		t.Helper()
		store := newRecordStore(upgradeTestSocket(t), func() time.Time { return t0 })
		a, err := store.startAttempt("g-old", "old", "cand", "/abs/candidate", t0)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.markCandidateReady(a.ID, a.CandidateGeneration, "cand", HandoverProtocol, pid, start, t0); err != nil {
			t.Fatal(err)
		}
		if err := store.markAcceptStopped(a.ID, 0, t0); err != nil {
			t.Fatal(err)
		}
		if err := store.tryTransfer(a.ID, t0.Add(UpgradeDeadline)); err != nil {
			t.Fatal(err)
		}
		if err := store.markReceiverAccepting(a.ID, a.CandidateGeneration, t0.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.completeAttempt(a.ID, EndNatural, t0.Add(2*time.Second)); err != nil {
			t.Fatal(err)
		}
		// Simulate the receiver having exited so reconciliation will attempt
		// to record a failure.
		if err := store.update(func(rec *lifecycleRecord) error {
			rec.attempt(a.ID).CandidateStart = "not-this-process-start"
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return store, a
	}
	waitSnapshot := func(t *testing.T, snapshot <-chan struct{}) {
		t.Helper()
		select {
		case <-snapshot:
		case <-time.After(5 * time.Second):
			t.Fatal("reconciliation never reached the pre-write barrier")
		}
	}
	type reconciled struct {
		attempt *UpgradeAttempt
		err     error
	}

	t.Run("later transfer during reconcile preserves completed result", func(t *testing.T) {
		store, a := setup(t)
		snapshot := make(chan struct{})
		allow := make(chan struct{})
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(allow) }) }
		t.Cleanup(release)
		store.beforeReconcileWrite = func() {
			close(snapshot)
			<-allow
		}
		done := make(chan reconciled, 1)
		go func() {
			got, err := store.readAttemptReconciled(a.ID)
			done <- reconciled{got, err}
		}()
		waitSnapshot(t, snapshot)

		// Interleave a legal B→C handover after the query observed A→B with
		// receiver B already gone; C then activates and B exits naturally.
		b, err := store.startAttempt(a.CandidateGeneration, "cand", "next", "/abs/next", t0.Add(3*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if err := store.markCandidateReady(b.ID, b.CandidateGeneration, "next", HandoverProtocol, pid, start, t0.Add(3*time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := store.markAcceptStopped(b.ID, 0, t0.Add(3*time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := store.tryTransfer(b.ID, t0.Add(3*time.Second).Add(UpgradeDeadline)); err != nil {
			t.Fatal(err)
		}
		if err := store.markReceiverAccepting(b.ID, b.CandidateGeneration, t0.Add(4*time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.completeAttempt(b.ID, EndNatural, t0.Add(4*time.Second)); err != nil {
			t.Fatal(err)
		}

		release()
		select {
		case got := <-done:
			if got.err != nil {
				t.Fatal(got.err)
			}
			if got.attempt.Phase != PhaseCompleted || got.attempt.ReceiverGeneration != a.CandidateGeneration ||
				!got.attempt.ReceiverAccepting || got.attempt.FailureStage != "" || got.attempt.FailureReason != "" {
				t.Fatalf("reconciled superseded attempt = %+v, want unchanged completed result", got.attempt)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("reconciliation did not finish")
		}
		stored, err := store.readAttempt(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if stored.Phase != PhaseCompleted || stored.ReceiverGeneration != a.CandidateGeneration || !stored.ReceiverAccepting {
			t.Fatalf("stored superseded attempt = %+v, want completed receiver preserved", stored)
		}
		latest, err := store.readAttempt(b.ID)
		if err != nil {
			t.Fatal(err)
		}
		if latest.TransferPoint <= a.TransferPoint || latest.Phase != PhaseCompleted ||
			latest.ReceiverGeneration != b.CandidateGeneration || !latest.ReceiverAccepting || !latest.OldExited {
			t.Fatalf("later attempt = %+v, want completed B→C receiver C", latest)
		}
	})

	t.Run("no later transfer reports receiver failure", func(t *testing.T) {
		store, a := setup(t)
		snapshot := make(chan struct{})
		allow := make(chan struct{})
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(allow) }) }
		t.Cleanup(release)
		store.beforeReconcileWrite = func() {
			close(snapshot)
			<-allow
		}
		done := make(chan reconciled, 1)
		go func() {
			got, err := store.readAttemptReconciled(a.ID)
			done <- reconciled{got, err}
		}()
		waitSnapshot(t, snapshot)
		release()
		select {
		case got := <-done:
			if got.err != nil {
				t.Fatal(got.err)
			}
			if got.attempt.Phase != PhaseFailed || got.attempt.ReceiverGeneration != ReceiverNone ||
				got.attempt.FailureStage != "receiver" || got.attempt.FailureReason != "receiving generation is no longer running" ||
				got.attempt.ReceiverAccepting || !got.attempt.OldExited {
				t.Fatalf("reconciled real failure = %+v, want receiver failure", got.attempt)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("reconciliation did not finish")
		}
	})
}

func TestControlServer__RejectsPeerOtherThanOwnerAndAdmitsOwner(t *testing.T) {
	dir := upgradeTestSocket(t)
	dir = filepath.Dir(dir)

	deniedCalled := false
	denied := newControlServer(filepath.Join(dir, "deny.ctl"), uint32(os.Getuid())+1, func(ControlRequest) ControlResponse {
		deniedCalled = true
		return ControlResponse{OK: true}
	}, nil)
	if err := denied.listen(); err != nil {
		t.Fatal(err)
	}
	denied.start()
	defer denied.shutdown()
	resp, err := SendControl(filepath.Join(dir, "deny.ctl"), ControlRequest{Op: "query"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.OK || !strings.Contains(resp.Error, "unauthorized") {
		t.Fatalf("unauthorized response = %+v", resp)
	}
	if deniedCalled {
		t.Fatal("control handler ran for a peer that is not the instance owner")
	}

	admittedCalled := false
	admitted := newControlServer(filepath.Join(dir, "admit.ctl"), uint32(os.Getuid()), func(req ControlRequest) ControlResponse {
		admittedCalled = true
		return ControlResponse{OK: true, Status: req.Op}
	}, nil)
	if err := admitted.listen(); err != nil {
		t.Fatal(err)
	}
	admitted.start()
	defer admitted.shutdown()
	resp, err = SendControl(filepath.Join(dir, "admit.ctl"), ControlRequest{Op: "query"})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.OK || !admittedCalled || resp.Status != "query" {
		t.Fatalf("owner response = %+v, called=%v", resp, admittedCalled)
	}
}

func TestUpgradeStart__RefusesInvalidCandidatesAndTCPListenDeployment(t *testing.T) {
	l, _ := startUpgradeTestLifecycle(t, UnixOptions{})
	good := upgradeTestCandidate(t, "sleep")

	cases := []struct {
		name string
		path string
		want string
	}{
		{"empty", "", "required"},
		{"relative", "relative/candidate", "absolute"},
		{"missing", filepath.Join(filepath.Dir(good), "missing"), "no such file"},
		{"directory", filepath.Dir(good), "directory"},
		{"not-executable", filepath.Join(filepath.Dir(good), "plain"), "not executable"},
		{"not-rsbxd", upgradeTestCandidate(t, "not-rsbxd"), "not a compatible rsbxd artifact"},
		{"wrong-protocol", upgradeTestCandidate(t, "wrong-protocol"), "handover protocol"},
	}
	plain := filepath.Join(filepath.Dir(good), "plain")
	if err := os.WriteFile(plain, []byte("plain"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := l.startUpgrade(tc.path); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("startUpgrade(%q) error = %v, want containing %q", tc.path, err, tc.want)
			}
		})
	}
	rec, err := l.store.read()
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Attempts) != 0 {
		t.Fatalf("refused requests created attempts: %+v", rec.Attempts)
	}

	control := filepath.Join(filepath.Dir(good), "tcp.ctl")
	stop, err := StartTCPControl(control, "v", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	resp, err := SendControl(control, ControlRequest{Op: "upgrade", Candidate: good})
	if err != nil {
		t.Fatal(err)
	}
	if resp.OK || !strings.Contains(resp.Error, "TCP listen") {
		t.Fatalf("TCP deployment upgrade response = %+v, want explicit refusal", resp)
	}
}

func TestUpgrade__CandidateNotReadyRevokesAtDeadlineAndOldStillAccepts(t *testing.T) {
	l, _ := startUpgradeTestLifecycle(t, UnixOptions{Deadline: 150 * time.Millisecond})
	candidate := upgradeTestCandidate(t, "sleep")

	a, err := l.startUpgrade(candidate)
	if err != nil {
		t.Fatal(err)
	}
	candProc := waitStartedCandidate(t, l)
	if _, err := l.startUpgrade(candidate); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("second upgrade while preparing = %v, want busy", err)
	}
	revoked := waitUpgradeAttempt(t, l.store, a.ID, "revoked", func(x *UpgradeAttempt) bool {
		return x.Phase == PhaseRevoked
	})
	if revoked.FailureStage != "deadline" || revoked.ReceiverGeneration != l.genID() || revoked.AcceptStopped {
		t.Fatalf("revoked attempt = %+v", revoked)
	}
	waitProcessGone(t, candProc.Pid, "deadline-revoked candidate")
	// The old generation must keep accepting after a pre-switch revocation.
	conn, err := net.Dial("unix", l.socket)
	if err != nil {
		t.Fatalf("old generation stopped accepting after revoke: %v", err)
	}
	waitConnCount(t, l, 1)
	if got, code := execOnConn(t, conn, "printf old-after-revoke"); got != "old-after-revoke" || code != 0 {
		t.Fatalf("old command after revoke = %q, %d", got, code)
	}
	conn.Close()
	waitConnCount(t, l, 0)

	retry, err := l.startUpgrade(candidate)
	if err != nil {
		t.Fatalf("retry after revoke = %v", err)
	}
	if retry.ID == a.ID {
		t.Fatalf("retry reused attempt id %s", retry.ID)
	}
}

func TestUpgrade__CandidateExitsBeforeReadyRevokesAndOldSessionContinues(t *testing.T) {
	l, _ := startUpgradeTestLifecycle(t, UnixOptions{Deadline: 3 * time.Second})
	oldConn, err := net.Dial("unix", l.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer oldConn.Close()
	waitConnCount(t, l, 1)

	a, err := l.startUpgrade(upgradeTestCandidate(t, "exit"))
	if err != nil {
		t.Fatal(err)
	}
	revoked := waitUpgradeAttempt(t, l.store, a.ID, "candidate exit before ready", func(x *UpgradeAttempt) bool {
		return x.Phase == PhaseRevoked
	})
	if revoked.FailureStage != "start" || revoked.ReceiverGeneration != l.genID() ||
		revoked.AcceptStopped || revoked.TransferPoint != 0 {
		t.Fatalf("revoked attempt after candidate exit = %+v", revoked)
	}
	// The old session accepted before the failed attempt keeps running, and a
	// corrected candidate can be started afterwards.
	if got, code := execOnConn(t, oldConn, "printf old-session-continues"); got != "old-session-continues" || code != 0 {
		t.Fatalf("old session after candidate exit = %q, %d", got, code)
	}
	retry, err := l.startUpgrade(upgradeTestCandidate(t, "sleep"))
	if err != nil {
		t.Fatalf("retry after candidate start failure = %v", err)
	}
	if retry.ID == a.ID {
		t.Fatalf("retry reused attempt id %s", a.ID)
	}
}

// The daemon's reaper must not collect the handover probe: its exit status and
// output belong to exec.Cmd.Wait in probeCandidate.
func TestProbeCandidate__RegistersDirectChildUntilWait(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "probe.pid")
	gate := filepath.Join(dir, "probe.gate")
	t.Setenv("RSBX_TEST_PROBE_PIDFILE", pidFile)
	t.Setenv("RSBX_TEST_PROBE_GATE", gate)
	candidate := filepath.Join(dir, "probe.sh")
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"-handover-probe\" ]; then\n" +
		"  echo $$ > \"$RSBX_TEST_PROBE_PIDFILE\"\n" +
		"  while [ ! -f \"$RSBX_TEST_PROBE_GATE\" ]; do sleep 0.01; done\n" +
		"  echo '{\"protocol\":1,\"version\":\"probe-gated\"}'\n" +
		"  exit 0\n" +
		"fi\n" +
		"exit 1\n"
	if err := os.WriteFile(candidate, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	reaper := newChildReaper()
	orig := defaultChildReaper
	defaultChildReaper = reaper
	type probeResult struct {
		version string
		err     error
	}
	done := make(chan probeResult, 1)
	finished := make(chan struct{})
	t.Cleanup(func() {
		_ = os.WriteFile(gate, nil, 0o600)
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Errorf("probeCandidate did not return during cleanup")
		}
		defaultChildReaper = orig
	})
	go func() {
		version, err := probeCandidate(candidate)
		done <- probeResult{version, err}
		close(finished)
	}()

	pid := waitPIDFile(t, pidFile)
	waitDirectChild(t, reaper, pid, true, "probe child")
	if err := os.WriteFile(gate, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case res := <-done:
		if res.err != nil || res.version != "probe-gated" {
			t.Fatalf("probeCandidate = %q, %v, want version probe-gated", res.version, res.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("probeCandidate did not return after the child was released")
	}
	waitDirectChild(t, reaper, pid, false, "probe child")
}

// The upgrade candidate outlives its start call, so it must stay registered as
// a direct child until its wait goroutine collects the exit status.
func TestSpawnCandidate__RegistersDirectChildUntilExit(t *testing.T) {
	reaper := newChildReaper()
	orig := defaultChildReaper
	defaultChildReaper = reaper
	t.Cleanup(func() { defaultChildReaper = orig })
	l, _ := startUpgradeTestLifecycle(t, UnixOptions{Deadline: 3 * time.Second})

	if _, err := l.startUpgrade(upgradeTestCandidate(t, "sleep")); err != nil {
		t.Fatal(err)
	}
	candProc := waitStartedCandidate(t, l)
	waitDirectChild(t, reaper, candProc.Pid, true, "candidate")
	if err := candProc.Kill(); err != nil {
		t.Fatalf("kill candidate: %v", err)
	}
	waitDirectChild(t, reaper, candProc.Pid, false, "candidate")
	waitProcessGone(t, candProc.Pid, "candidate")
}

func waitPIDFile(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		raw, err := os.ReadFile(path)
		if err == nil {
			pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw)))
			if convErr == nil && pid > 0 {
				return pid
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("pid file %s never held a pid (last err %v)", path, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitDirectChild(t *testing.T, reaper *childReaper, pid int, want bool, what string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if directChildPids(reaper)[pid] == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s pid %d registered = %v, want %v", what, pid, !want, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestUpgrade__DeadlineCrossedWhileWaitingForRecordLockRevokesAndOldKeepsAccepting(t *testing.T) {
	lockHeld := make(chan *os.File, 1)
	var held *os.File
	var heldMu sync.Mutex
	releaseHeld := func() {
		heldMu.Lock()
		f := held
		held = nil
		heldMu.Unlock()
		if f != nil {
			_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
			_ = f.Close()
		}
	}
	t.Cleanup(releaseHeld)

	var l *lifecycle
	l, _ = startUpgradeTestLifecycle(t, UnixOptions{
		Deadline: 200 * time.Millisecond,
		beforeTransfer: func(*os.Process, <-chan struct{}) {
			f, err := os.OpenFile(l.socket+".lifecycle.lock", os.O_CREATE|os.O_RDWR, 0o600)
			if err != nil {
				t.Errorf("open record lock: %v", err)
				return
			}
			if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
				f.Close()
				t.Errorf("lock record: %v", err)
				return
			}
			heldMu.Lock()
			held = f
			heldMu.Unlock()
			lockHeld <- f
		},
	})
	candidate := upgradeTestCandidate(t, "sleep")
	started := time.Now()
	a, err := l.startUpgrade(candidate)
	if err != nil {
		t.Fatal(err)
	}
	candProc := waitStartedCandidate(t, l)
	if err := l.store.markCandidateReady(a.ID, a.CandidateGeneration, "candidate-test", HandoverProtocol, 0, "", l.now()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-lockHeld:
	case <-time.After(5 * time.Second):
		t.Fatal("upgrade never reached the record-lock boundary")
	}
	// Keep the record lock held while the attempt deadline passes, so the
	// transfer decision is made only after acquiring the contended lock.
	time.Sleep(time.Until(started.Add(200*time.Millisecond)) + 100*time.Millisecond)
	releaseHeld()

	revoked := waitUpgradeAttempt(t, l.store, a.ID, "deadline revocation under lock contention", func(x *UpgradeAttempt) bool {
		return x.Phase == PhaseRevoked
	})
	if revoked.FailureStage != "deadline" || revoked.TransferPoint != 0 || revoked.ReceiverGeneration != l.genID() || revoked.AcceptStopped {
		t.Fatalf("attempt after contended deadline = %+v, want revoked with no transfer", revoked)
	}
	if err := l.store.markReceiverAccepting(a.ID, a.CandidateGeneration, l.now()); err == nil {
		t.Fatal("candidate acquired receiving right despite deadline revocation")
	}
	waitProcessGone(t, candProc.Pid, "contended deadline candidate")
	conn, err := net.Dial("unix", l.socket)
	if err != nil {
		t.Fatalf("old generation did not keep accepting after contended revocation: %v", err)
	}
	waitConnCount(t, l, 1)
	if got, code := execOnConn(t, conn, "printf old-still-receives"); got != "old-still-receives" || code != 0 {
		t.Fatalf("old command after contended revocation = %q, %d", got, code)
	}
	conn.Close()
	waitConnCount(t, l, 0)
}

func TestUpgrade__CandidateExitAfterStopResumesAcceptingOnOldEntry(t *testing.T) {
	var hookRan atomic.Bool
	l, _ := startUpgradeTestLifecycle(t, UnixOptions{
		Deadline: 3 * time.Second,
		beforeTransfer: func(proc *os.Process, exited <-chan struct{}) {
			hookRan.Store(true)
			_ = proc.Kill()
			<-exited
		},
	})
	candidate := upgradeTestCandidate(t, "sleep")
	a, err := l.startUpgrade(candidate)
	if err != nil {
		t.Fatal(err)
	}
	candProc := waitStartedCandidate(t, l)
	if err := l.store.markCandidateReady(a.ID, a.CandidateGeneration, "candidate-test", HandoverProtocol, 0, "", l.now()); err != nil {
		t.Fatal(err)
	}
	revoked := waitUpgradeAttempt(t, l.store, a.ID, "revoked", func(x *UpgradeAttempt) bool {
		return x.Phase == PhaseRevoked
	})
	if !hookRan.Load() {
		t.Fatal("candidate was not failed at the stop/transfer boundary")
	}
	if revoked.FailureStage != "candidate" || revoked.ReceiverGeneration != l.genID() || revoked.AcceptStopped {
		t.Fatalf("revoked attempt = %+v", revoked)
	}
	waitProcessGone(t, candProc.Pid, "failed candidate")
	conn, err := net.Dial("unix", l.socket)
	if err != nil {
		t.Fatalf("old entry did not resume accepting: %v", err)
	}
	waitConnCount(t, l, 1)
	conn.Close()
	waitConnCount(t, l, 0)
}

func TestUpgrade__TransferStopsOldAcceptingAndDrainsAfterLastOldConnection(t *testing.T) {
	l, _ := startUpgradeTestLifecycle(t, UnixOptions{Deadline: 3 * time.Second})
	candidate := upgradeTestCandidate(t, "sleep")

	oldConn, err := net.Dial("unix", l.socket)
	if err != nil {
		t.Fatal(err)
	}
	waitConnCount(t, l, 1)

	a, err := l.startUpgrade(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.store.markCandidateReady(a.ID, a.CandidateGeneration, "candidate-test", HandoverProtocol, 0, "", l.now()); err != nil {
		t.Fatal(err)
	}
	transferred := waitUpgradeAttempt(t, l.store, a.ID, "transferred", func(x *UpgradeAttempt) bool {
		return x.TransferPoint != 0
	})
	if transferred.ReceiverGeneration != a.CandidateGeneration || !transferred.AcceptStopped || transferred.OldUnsettled != 1 {
		t.Fatalf("transferred attempt = %+v", transferred)
	}
	if err := l.store.markReceiverAccepting(a.ID, a.CandidateGeneration, l.now()); err != nil {
		t.Fatal(err)
	}
	// The old generation closed its listener: a fresh connection queues in the
	// shared socket and is not accepted by old.
	queued, err := net.Dial("unix", l.socket)
	if err != nil {
		t.Fatalf("queued connection failed while entry stays open: %v", err)
	}
	defer queued.Close()
	time.Sleep(50 * time.Millisecond)
	if got := l.tracker.count(); got != 1 {
		t.Fatalf("old generation accepted a post-transfer connection: tracked=%d, want 1", got)
	}
	select {
	case <-l.oldExitedCh:
		t.Fatal("old generation exited while an old connection was still open")
	default:
	}
	oldConn.Close()
	select {
	case <-l.oldExitedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("old generation did not exit after its last connection settled")
	}
	done := waitUpgradeAttempt(t, l.store, a.ID, "completed", func(x *UpgradeAttempt) bool {
		return x.OldExited
	})
	if done.Phase != PhaseCompleted || done.EndMethod != EndNatural || done.ReceiverGeneration != a.CandidateGeneration || !done.ReceiverAccepting {
		t.Fatalf("completed attempt = %+v", done)
	}
}

func TestUpgrade__ReceiverExitMarksFailureAndOldDoesNotTakeBackEntry(t *testing.T) {
	l, _ := startUpgradeTestLifecycle(t, UnixOptions{Deadline: 3 * time.Second})
	candidate := upgradeTestCandidate(t, "sleep")

	oldConn, err := net.Dial("unix", l.socket)
	if err != nil {
		t.Fatal(err)
	}
	waitConnCount(t, l, 1)

	a, err := l.startUpgrade(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.store.markCandidateReady(a.ID, a.CandidateGeneration, "candidate-test", HandoverProtocol, 0, "", l.now()); err != nil {
		t.Fatal(err)
	}
	waitUpgradeAttempt(t, l.store, a.ID, "transferred", func(x *UpgradeAttempt) bool { return x.TransferPoint != 0 })
	if err := l.store.markReceiverAccepting(a.ID, a.CandidateGeneration, l.now()); err != nil {
		t.Fatal(err)
	}

	l.candMu.Lock()
	cand := l.cand
	l.candMu.Unlock()
	if cand == nil || cand.Process == nil {
		t.Fatal("no candidate process was started")
	}
	_ = cand.Process.Kill()

	failed := waitUpgradeAttempt(t, l.store, a.ID, "receiver failure", func(x *UpgradeAttempt) bool {
		return x.Phase == PhaseFailed
	})
	if failed.ReceiverGeneration != ReceiverNone || failed.FailureStage != "receiver" {
		t.Fatalf("receiver failure = %+v", failed)
	}
	if _, err := net.Dial("unix", l.socket); err == nil {
		t.Fatal("old generation reclaimed the entry after the receiver exited")
	}
	select {
	case <-l.oldExitedCh:
		t.Fatal("old generation exited while its own connection was still open")
	default:
	}
	oldConn.Close()
	select {
	case <-l.oldExitedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("old generation did not exit after its connection settled")
	}
	done := waitUpgradeAttempt(t, l.store, a.ID, "old exited", func(x *UpgradeAttempt) bool { return x.OldExited })
	if done.Phase != PhaseFailed || done.ReceiverGeneration != ReceiverNone {
		t.Fatalf("completed after receiver failure = %+v", done)
	}
}

func TestUpgrade__WaitTimeoutDoesNotKillSessionsAndForceEndsOnlyOldGeneration(t *testing.T) {
	l, _ := startUpgradeTestLifecycle(t, UnixOptions{Deadline: 3 * time.Second})
	candidate := upgradeTestCandidate(t, "sleep")

	conn1, err := net.Dial("unix", l.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn1.Close()
	conn2, err := net.Dial("unix", l.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	waitConnCount(t, l, 2)

	a, err := l.startUpgrade(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.store.markCandidateReady(a.ID, a.CandidateGeneration, "candidate-test", HandoverProtocol, 0, "", l.now()); err != nil {
		t.Fatal(err)
	}
	waitUpgradeAttempt(t, l.store, a.ID, "transferred", func(x *UpgradeAttempt) bool { return x.TransferPoint != 0 })
	if err := l.store.markReceiverAccepting(a.ID, a.CandidateGeneration, l.now()); err != nil {
		t.Fatal(err)
	}

	zero := 0
	resp, err := SendControl(l.control, ControlRequest{Op: "wait", Attempt: a.ID, TimeoutSeconds: &zero})
	if err != nil {
		t.Fatal(err)
	}
	if resp.OK || !strings.Contains(resp.Error, "positive integer") {
		t.Fatalf("wait with zero timeout = %+v, want invalid", resp)
	}

	one := 1
	resp, err = SendControl(l.control, ControlRequest{Op: "wait", Attempt: a.ID, TimeoutSeconds: &one})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Status != "drain_timeout" || resp.Attempt == nil {
		t.Fatalf("wait timeout response = %+v", resp)
	}
	if resp.Attempt.OldUnsettled != 2 || resp.Attempt.Phase != PhaseDraining || resp.Attempt.ReceiverGeneration != a.CandidateGeneration {
		t.Fatalf("wait timeout attempt = %+v, want draining with 2 unsettled", resp.Attempt)
	}
	if l.tracker.count() != 2 {
		t.Fatal("drain timeout changed or terminated old sessions")
	}
	select {
	case <-l.oldExitedCh:
		t.Fatal("drain timeout retired the old generation")
	default:
	}

	resp, err = SendControl(l.control, ControlRequest{Op: "force", Attempt: a.ID, Generation: a.CandidateGeneration})
	if err != nil {
		t.Fatal(err)
	}
	if resp.OK || !strings.Contains(resp.Error, "current receiver") {
		t.Fatalf("force on receiver = %+v, want refusal", resp)
	}
	resp, err = SendControl(l.control, ControlRequest{Op: "force", Attempt: a.ID, Generation: "g-stale"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.OK || !strings.Contains(resp.Error, "not the draining old generation") {
		t.Fatalf("force on stale generation = %+v, want refusal", resp)
	}

	waiting := make(chan ControlResponse, 1)
	five := 5
	go func() {
		r, _ := SendControl(l.control, ControlRequest{Op: "wait", Attempt: a.ID, TimeoutSeconds: &five})
		waiting <- r
	}()
	time.Sleep(20 * time.Millisecond)

	resp, err = SendControl(l.control, ControlRequest{Op: "force", Attempt: a.ID, Generation: l.genID()})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Status != "forced" || resp.Attempt == nil {
		t.Fatalf("force response = %+v", resp)
	}
	if resp.Attempt.EndMethod != EndForced || !resp.Attempt.OldExited || resp.Attempt.ReceiverGeneration != a.CandidateGeneration {
		t.Fatalf("forced attempt = %+v", resp.Attempt)
	}
	select {
	case got := <-waiting:
		if !got.OK || got.Status != "drained" || got.Attempt == nil || !got.Attempt.OldExited {
			t.Fatalf("client waiting for drain = %+v, want drained", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("client waiting for drain was not released")
	}
	waitConnCount(t, l, 0)
	select {
	case <-l.oldExitedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("old generation did not retire after force drain")
	}
}

type acceptTimeline struct {
	mu          sync.Mutex
	waiting     map[string]int
	accepted    map[string]int
	events      []string
	bothWaiting bool
}

func newAcceptTimeline() *acceptTimeline {
	return &acceptTimeline{waiting: map[string]int{}, accepted: map[string]int{}}
}

func (tl *acceptTimeline) wait(gen string, waiting bool) {
	tl.mu.Lock()
	defer tl.mu.Unlock()
	if waiting {
		tl.waiting[gen]++
	} else if tl.waiting[gen] > 0 {
		tl.waiting[gen]--
	}
	tl.events = append(tl.events, fmt.Sprintf("acceptWait:%s:%v", gen, waiting))
	active := 0
	for _, n := range tl.waiting {
		if n > 0 {
			active++
		}
	}
	if active > 1 {
		tl.bothWaiting = true
	}
}

func (tl *acceptTimeline) accept(gen string) {
	tl.mu.Lock()
	defer tl.mu.Unlock()
	tl.accepted[gen]++
	tl.events = append(tl.events, "accept:"+gen)
}

func (tl *acceptTimeline) event(e string) {
	tl.mu.Lock()
	defer tl.mu.Unlock()
	tl.events = append(tl.events, e)
}

func (tl *acceptTimeline) snapshot() ([]string, map[string]int, map[string]int, bool) {
	tl.mu.Lock()
	defer tl.mu.Unlock()
	events := append([]string(nil), tl.events...)
	accepted := make(map[string]int, len(tl.accepted))
	for k, v := range tl.accepted {
		accepted[k] = v
	}
	waiting := make(map[string]int, len(tl.waiting))
	for k, v := range tl.waiting {
		waiting[k] = v
	}
	return events, accepted, waiting, tl.bothWaiting
}

type inProcessCandidate struct {
	mu    sync.Mutex
	l     *lifecycle
	spawn chan *lifecycle
	done  chan error
}

// installInProcessCandidate drives a real candidate lifecycle inside the test
// process, inheriting the old generation's listener and lock descriptors the
// same way a spawned candidate process does.
func installInProcessCandidate(t *testing.T, old *lifecycle, opts UnixOptions) *inProcessCandidate {
	t.Helper()
	ipc := &inProcessCandidate{spawn: make(chan *lifecycle, 1), done: make(chan error, 1)}
	old.spawnCandidateHook = func(a UpgradeAttempt) (*exec.Cmd, <-chan struct{}, error) {
		exR, exW, err := os.Pipe()
		if err != nil {
			return nil, nil, err
		}
		defer exR.Close()
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			exW.Close()
			return nil, nil, err
		}
		if err := sendHandoffFD(pair[0], old.ln.rawFD()); err != nil {
			unix.Close(pair[0])
			unix.Close(pair[1])
			exW.Close()
			return nil, nil, err
		}
		unix.Close(pair[0])
		old.lockFileMu.Lock()
		lockFile := old.lockFile
		old.lockFileMu.Unlock()
		if lockFile == nil {
			unix.Close(pair[1])
			exW.Close()
			return nil, nil, errors.New("old generation does not hold the instance lock")
		}
		lockFD, err := unix.Dup(int(lockFile.Fd()))
		if err != nil {
			unix.Close(pair[1])
			exW.Close()
			return nil, nil, err
		}
		oldExitFD, err := unix.Dup(int(exR.Fd()))
		if err != nil {
			unix.Close(lockFD)
			unix.Close(pair[1])
			exW.Close()
			return nil, nil, err
		}
		old.candMu.Lock()
		old.oldExitWrite = exW
		old.candMu.Unlock()
		candidate := newLifecycle(UnixOptions{
			Socket:                 old.socket,
			Control:                old.control,
			Version:                "candidate-test",
			Handoff:                &HandoffSpec{AttemptID: a.ID, Generation: a.CandidateGeneration, HandoffFD: pair[1], LockFD: lockFD, OldExitFD: oldExitFD},
			beforeCandidateReady:   opts.beforeCandidateReady,
			beforeReceiverActivate: opts.beforeReceiverActivate,
			onAcceptWait:           opts.onAcceptWait,
			onAccept:               opts.onAccept,
		})
		candidate.setGen(a.CandidateGeneration)
		ipc.mu.Lock()
		ipc.l = candidate
		ipc.mu.Unlock()
		exited := make(chan struct{})
		go func() {
			err := candidate.runCandidate()
			ipc.done <- err
			close(exited)
		}()
		ipc.spawn <- candidate
		return nil, exited, nil
	}
	t.Cleanup(func() {
		ipc.mu.Lock()
		c := ipc.l
		ipc.mu.Unlock()
		if c == nil {
			return
		}
		c.retire()
		select {
		case <-ipc.done:
		case <-time.After(5 * time.Second):
			t.Errorf("in-process candidate did not stop")
		}
		c.releaseLock()
	})
	return ipc
}

func (ipc *inProcessCandidate) waitSpawn(t *testing.T) *lifecycle {
	t.Helper()
	select {
	case c := <-ipc.spawn:
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("in-process candidate was never started")
		return nil
	}
}

func execOnConn(t *testing.T, c net.Conn, script string) (string, int) {
	t.Helper()
	req := &proto.ExecReq{Target: "/bin/sh", Argv: []string{"/bin/sh", "-c", script}}
	if err := proto.WriteFrame(c, proto.TExec, req.Encode()); err != nil {
		t.Fatalf("write exec request: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var out strings.Builder
	for {
		f, err := proto.ReadFrame(c)
		if err != nil {
			t.Fatalf("read exec response: %v", err)
		}
		switch f.Type {
		case proto.TStdout, proto.TStderr:
			out.Write(f.Payload)
		case proto.TExit:
			return out.String(), proto.ParseExit(f.Payload)
		}
	}
}

func TestCandidateHandoff__TwoGenerationsKeepOneReceiverAcrossLifecycle(t *testing.T) {
	tl := newAcceptTimeline()
	readyGate := make(chan struct{})
	transferGate := make(chan struct{})
	transferReady := make(chan struct{})
	preReady := make(chan struct{})
	activateReady := make(chan struct{})
	activateGate := make(chan struct{})
	var releaseReady, releaseTransfer, releaseActivate sync.Once
	t.Cleanup(func() {
		releaseReady.Do(func() { close(readyGate) })
		releaseTransfer.Do(func() { close(transferGate) })
		releaseActivate.Do(func() { close(activateGate) })
	})

	old, _ := startUpgradeTestLifecycle(t, UnixOptions{
		Deadline:     10 * time.Second,
		onAcceptWait: tl.wait,
		onAccept:     tl.accept,
		beforeStopAccept: func() {
			tl.event("old:beforeStopAccept")
		},
		afterStopAccept: func() {
			tl.event("old:stopAccept:settled")
		},
		beforeTransfer: func(*os.Process, <-chan struct{}) {
			tl.event("old:beforeTransfer")
			close(transferReady)
			<-transferGate
		},
		onTransferred: func(id string) {
			tl.event("transfer:" + id)
		},
	})
	oldGen := old.genID()
	tl.event("old:gen:" + oldGen)
	candidatePath := upgradeTestCandidate(t, "sleep")
	ipc := installInProcessCandidate(t, old, UnixOptions{
		beforeCandidateReady: func() {
			close(preReady)
			<-readyGate
		},
		beforeReceiverActivate: func() {
			close(activateReady)
			<-activateGate
		},
		onAcceptWait: tl.wait,
		onAccept:     tl.accept,
	})
	endpointBefore, err := os.Stat(old.socket)
	if err != nil {
		t.Fatalf("stat entry before upgrade: %v", err)
	}

	// The old generation is the only one waiting to accept before the switch.
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, _, waiting, both := tl.snapshot()
		if waiting[oldGen] > 0 {
			if both {
				t.Fatal("two generations waited to accept before the switch")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("old generation never entered its accept loop")
		}
		time.Sleep(2 * time.Millisecond)
	}

	// A connection accepted by old but not yet initialized crosses the switch.
	rawOld, err := net.Dial("unix", old.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer rawOld.Close()
	waitConnCount(t, old, 1)

	a, err := old.startUpgrade(candidatePath)
	if err != nil {
		t.Fatal(err)
	}
	// During prepare the candidate process exists but has not reported ready.
	cand := ipc.waitSpawn(t)
	select {
	case <-preReady:
	case <-time.After(5 * time.Second):
		t.Fatal("candidate never reached the pre-ready boundary")
	}
	waitUpgradeAttempt(t, old.store, a.ID, "preparing", func(x *UpgradeAttempt) bool {
		return x.Phase == PhasePreparing && !x.CandidateReady
	})
	if _, err := old.startUpgrade(candidatePath); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("second upgrade during prepare = %v, want busy", err)
	}
	if lk, err := LockInstance(old.socket + ".lock"); err == nil {
		lk.Close()
		t.Fatal("ordinary second instance was admitted during prepare")
	}
	prepConn, err := net.Dial("unix", old.socket)
	if err != nil {
		t.Fatalf("old generation stopped accepting during prepare: %v", err)
	}
	waitConnCount(t, old, 2)
	prepConn.Close()
	waitConnCount(t, old, 1)

	releaseReady.Do(func() { close(readyGate) })
	select {
	case <-transferReady:
	case <-time.After(5 * time.Second):
		t.Fatal("upgrade never reached the stop/transfer boundary")
	}
	stopped, err := old.store.readAttempt(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stopped.Phase != PhaseStopped || !stopped.AcceptStopped || stopped.AcceptStopped && stopped.OldUnsettled != 1 ||
		stopped.TransferPoint != 0 || stopped.ReceiverGeneration != ReceiverNone {
		t.Fatalf("stopped attempt = %+v, want one accepted old connection settled", stopped)
	}
	candGen := cand.genID()
	if _, _, waiting, both := tl.snapshot(); waiting[oldGen] != 0 || waiting[candGen] != 0 || both {
		t.Fatalf("accept waiters at stop barrier = %v (both=%v), want none", waiting, both)
	}
	if cand.tracker.count() != 0 {
		t.Fatalf("candidate tracked %d connections before transfer", cand.tracker.count())
	}

	// Connections dialed while old has stopped and the candidate has no right
	// yet must queue on the same entry instead of failing.
	queued1, err := net.Dial("unix", old.socket)
	if err != nil {
		t.Fatalf("queued connection 1 during stop: %v", err)
	}
	defer queued1.Close()
	queued2, err := net.Dial("unix", old.socket)
	if err != nil {
		t.Fatalf("queued connection 2 during stop: %v", err)
	}
	defer queued2.Close()
	if _, err := old.startUpgrade(candidatePath); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("second upgrade during stop = %v, want busy", err)
	}
	if lk, err := LockInstance(old.socket + ".lock"); err == nil {
		lk.Close()
		t.Fatal("ordinary second instance was admitted during stop")
	}
	if old.tracker.count() != 1 || cand.tracker.count() != 0 {
		t.Fatalf("connections accepted before switch: old=%d candidate=%d", old.tracker.count(), cand.tracker.count())
	}

	releaseTransfer.Do(func() { close(transferGate) })
	select {
	case <-activateReady:
	case <-time.After(10 * time.Second):
		t.Fatal("candidate never reached receiver activation after transfer")
	}
	// The candidate has the receiving right recorded but has not activated yet.
	// Queries must report takeover pending and the old generation must not take
	// the entry back.
	resp, err := SendControl(old.control, ControlRequest{Op: "query", Attempt: a.ID})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Attempt == nil || resp.Attempt.TransferPoint == 0 ||
		resp.Attempt.ReceiverGeneration != a.CandidateGeneration ||
		resp.Attempt.ReceiverAccepting || resp.Attempt.Phase != PhaseTakeoverPending {
		t.Fatalf("takeover pending query = %+v", resp)
	}
	if _, err := old.startUpgrade(candidatePath); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("second upgrade while takeover pending = %v, want busy", err)
	}
	if old.tracker.count() != 1 || cand.tracker.count() != 0 {
		t.Fatalf("connections during takeover pending: old=%d candidate=%d", old.tracker.count(), cand.tracker.count())
	}
	if _, _, waiting, _ := tl.snapshot(); waiting[oldGen] != 0 || waiting[candGen] != 0 {
		t.Fatalf("accept waiters during takeover pending = %v, want none", waiting)
	}
	releaseActivate.Do(func() { close(activateGate) })
	waitUpgradeAttempt(t, old.store, a.ID, "receiver accepting", func(x *UpgradeAttempt) bool {
		return x.TransferPoint != 0 && x.ReceiverGeneration == a.CandidateGeneration && x.ReceiverAccepting
	})
	waitConnCount(t, cand, 2)
	if old.tracker.count() != 1 {
		t.Fatalf("old tracked %d connections after transfer, want the pre-switch one", old.tracker.count())
	}
	events, accepted, waiting, both := tl.snapshot()
	if both {
		t.Fatal("two generations were waiting to accept at the same time")
	}
	if waiting[oldGen] != 0 {
		t.Fatalf("old generation still waiting to accept after stop barrier: %v", waiting)
	}
	if accepted[oldGen] < 2 || accepted[candGen] != 2 {
		t.Fatalf("accepted counts at transfer = %v, want old>=2 and candidate=2", accepted)
	}
	idxStop, idxTransfer, idxCandWait := -1, -1, -1
	for i, e := range events {
		if e == "old:stopAccept:settled" && idxStop < 0 {
			idxStop = i
		}
		if strings.HasPrefix(e, "transfer:") && idxTransfer < 0 {
			idxTransfer = i
		}
		if e == "acceptWait:"+candGen+":true" && idxCandWait < 0 {
			idxCandWait = i
		}
	}
	if idxStop < 0 || idxTransfer < 0 || idxCandWait < 0 || !(idxStop < idxTransfer && idxTransfer < idxCandWait) {
		t.Fatalf("timeline did not order stop < transfer < candidate accept: stop=%d transfer=%d candidate=%d\n%v",
			idxStop, idxTransfer, idxCandWait, events)
	}

	// The queued connections are received once by the candidate on their first
	// attempt, without old seeing them.
	if got, code := execOnConn(t, queued1, "printf queued-1"); got != "queued-1" || code != 0 {
		t.Fatalf("queued connection 1 result = %q, %d", got, code)
	}
	if got, code := execOnConn(t, queued2, "printf queued-2"); got != "queued-2" || code != 0 {
		t.Fatalf("queued connection 2 result = %q, %d", got, code)
	}
	if _, accepted, _, _ := tl.snapshot(); accepted[oldGen] != 2 || accepted[candGen] != 2 {
		t.Fatalf("queued connection acceptance counts = %v, want old=2 candidate=2", accepted)
	}
	waitConnCount(t, old, 1)
	waitConnCount(t, cand, 0)

	// During drain, a second upgrade and an ordinary second instance are refused.
	if _, err := old.startUpgrade(candidatePath); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("second upgrade during drain = %v, want busy", err)
	}
	if lk, err := LockInstance(old.socket + ".lock"); err == nil {
		lk.Close()
		t.Fatal("ordinary second instance was admitted during drain")
	}

	// The connection accepted but uninitialized before the switch is still
	// served by the old generation.
	if got, code := execOnConn(t, rawOld, "printf old-cross"); got != "old-cross" || code != 0 {
		t.Fatalf("pre-switch uninitialized connection result = %q, %d", got, code)
	}
	waitConnCount(t, old, 0)
	done := waitUpgradeAttempt(t, old.store, a.ID, "completed after drain", func(x *UpgradeAttempt) bool {
		return x.OldExited
	})
	if done.Phase != PhaseCompleted || !done.ReceiverAccepting || done.EndMethod != EndNatural {
		t.Fatalf("completed attempt = %+v, want natural with receiver accepting kept", done)
	}
	select {
	case <-old.oldExitedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("old generation did not retire after its last connection settled")
	}
	// After old exits, the same entry still serves through the candidate.
	after, err := net.Dial("unix", old.socket)
	if err != nil {
		t.Fatalf("dial after old exit: %v", err)
	}
	defer after.Close()
	waitConnCount(t, cand, 1)
	if got, code := execOnConn(t, after, "printf after-exit"); got != "after-exit" || code != 0 {
		t.Fatalf("connection after old exit = %q, %d", got, code)
	}
	if _, accepted, _, both := tl.snapshot(); both || accepted[candGen] != 3 {
		t.Fatalf("final acceptance timeline = %v both=%v, want candidate=3", accepted, both)
	}
	endpointAfter, err := os.Stat(old.socket)
	if err != nil {
		t.Fatalf("stat entry after old exit: %v", err)
	}
	if !os.SameFile(endpointBefore, endpointAfter) {
		t.Fatal("the listening entry was re-created instead of inherited across the switch")
	}
}

func TestCandidateHandoff__OldExitBeforeReceiverActivationStillCompletes(t *testing.T) {
	activationReady := make(chan struct{})
	activateGate := make(chan struct{})
	var releaseActivate sync.Once
	t.Cleanup(func() { releaseActivate.Do(func() { close(activateGate) }) })

	old, _ := startUpgradeTestLifecycle(t, UnixOptions{Deadline: 5 * time.Second})
	candidatePath := upgradeTestCandidate(t, "sleep")
	ipc := installInProcessCandidate(t, old, UnixOptions{
		beforeReceiverActivate: func() {
			close(activationReady)
			<-activateGate
		},
	})

	a, err := old.startUpgrade(candidatePath)
	if err != nil {
		t.Fatal(err)
	}
	cand := ipc.waitSpawn(t)
	select {
	case <-activationReady:
	case <-time.After(5 * time.Second):
		t.Fatal("candidate never reached receiver activation")
	}
	if cand.tracker.count() != 0 {
		t.Fatalf("candidate accepted %d connections before activating", cand.tracker.count())
	}
	// With zero old connections the old generation exits before the candidate
	// confirms receiving; that must leave takeover pending rather than complete.
	pending := waitUpgradeAttempt(t, old.store, a.ID, "old exited before activation", func(x *UpgradeAttempt) bool {
		return x.OldExited && !x.ReceiverAccepting
	})
	if pending.Phase != PhaseTakeoverPending || pending.TransferPoint == 0 || pending.ReceiverGeneration != a.CandidateGeneration {
		t.Fatalf("pending attempt after old exit = %+v, want takeover pending", pending)
	}
	select {
	case <-old.oldExitedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("old generation did not retire with zero old connections")
	}

	releaseActivate.Do(func() { close(activateGate) })
	completed := waitUpgradeAttempt(t, old.store, a.ID, "completed after late activation", func(x *UpgradeAttempt) bool {
		return x.Phase == PhaseCompleted && x.ReceiverAccepting
	})
	if !completed.OldExited || completed.ReceiverGeneration != a.CandidateGeneration {
		t.Fatalf("completed after late activation = %+v", completed)
	}
	conn, err := net.Dial("unix", old.socket)
	if err != nil {
		t.Fatalf("dial after late activation: %v", err)
	}
	defer conn.Close()
	waitConnCount(t, cand, 1)
	if got, code := execOnConn(t, conn, "printf late-activated"); got != "late-activated" || code != 0 {
		t.Fatalf("connection after late activation = %q, %d", got, code)
	}
}

func TestHandoffFromEnv__ParsesDescriptorsAndRejectsMissingFields(t *testing.T) {
	for _, key := range []string{envHandoff, envAttempt, envGeneration, envHandoffFD, envLockFD, envOldExitFD} {
		t.Setenv(key, "")
	}
	if spec, ok, err := HandoffFromEnv(); ok || err != nil || spec != nil {
		t.Fatalf("empty env = %+v, %v, %v; want not a candidate", spec, ok, err)
	}
	t.Setenv(envHandoff, "1")
	t.Setenv(envAttempt, "a1")
	t.Setenv(envGeneration, "g2")
	t.Setenv(envHandoffFD, "5")
	t.Setenv(envLockFD, "3")
	t.Setenv(envOldExitFD, "4")
	spec, ok, err := HandoffFromEnv()
	if err != nil || !ok || spec.AttemptID != "a1" || spec.Generation != "g2" || spec.HandoffFD != 5 || spec.LockFD != 3 || spec.OldExitFD != 4 {
		t.Fatalf("candidate env = %+v, ok=%v, %v", spec, ok, err)
	}
	t.Setenv(envOldExitFD, "")
	if _, ok, err := HandoffFromEnv(); !ok || err == nil {
		t.Fatalf("missing old-exit fd = ok %v err %v, want candidate error", ok, err)
	}
}

func TestUpgradeRecord__UnknownVersionAndReceiverAreExplicit(t *testing.T) {
	store := newRecordStore(upgradeTestSocket(t), nil)
	t0 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	a, err := store.startAttempt("g-old", "", "", "/abs/candidate", t0)
	if err != nil {
		t.Fatal(err)
	}
	if a.SourceVersion != VersionUnknown || a.CandidateVersion != VersionUnknown {
		t.Fatalf("unknown versions recorded as %+v", a)
	}
	if err := store.update(func(rec *lifecycleRecord) error {
		rec.Attempts = append(rec.Attempts, UpgradeAttempt{ID: "legacy", SourceGeneration: "g0"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	legacy, err := store.readAttempt("legacy")
	if err != nil {
		t.Fatal(err)
	}
	if legacy.ReceiverGeneration != ReceiverUnknown {
		t.Fatalf("missing receiver generation = %q, want %q", legacy.ReceiverGeneration, ReceiverUnknown)
	}
}

func TestCandidateHandoff__InheritsEntryAndActivatesOnlyAfterTransfer(t *testing.T) {
	socket := upgradeTestSocket(t)
	dir := filepath.Dir(socket)
	store := newRecordStore(socket, nil)
	now := time.Now()
	a, err := store.startAttempt("g-old", "old", "cand", "/abs/candidate", now)
	if err != nil {
		t.Fatal(err)
	}
	oldEntry, err := listenUnixEntry(socket)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := LockInstance(socket + ".lock")
	if err != nil {
		oldEntry.Close()
		t.Fatal(err)
	}
	lockFD, err := unix.Dup(int(lock.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	exR, exW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldExitFD, err := unix.Dup(int(exR.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := sendHandoffFD(pair[0], oldEntry.rawFD()); err != nil {
		t.Fatal(err)
	}
	unix.Close(pair[0])

	ctl := filepath.Join(dir, "d.ctl")
	l := newLifecycle(UnixOptions{
		Socket: socket, Control: ctl, Version: "cand",
		Handoff: &HandoffSpec{AttemptID: a.ID, Generation: a.CandidateGeneration, HandoffFD: pair[1], LockFD: lockFD, OldExitFD: oldExitFD},
	})
	done := make(chan error, 1)
	go func() { done <- l.runCandidate() }()
	t.Cleanup(func() {
		l.retire()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("candidate process did not stop")
		}
		oldEntry.Close()
		exW.Close()
		exR.Close()
		lock.Close()
	})

	waitUpgradeAttempt(t, store, a.ID, "ready", func(x *UpgradeAttempt) bool { return x.CandidateReady })
	queued, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatalf("dial while entry still queued: %v", err)
	}
	defer queued.Close()
	time.Sleep(30 * time.Millisecond)
	if l.tracker.count() != 0 {
		t.Fatal("candidate accepted a connection before the access record granted it")
	}
	if err := store.markAcceptStopped(a.ID, 0, now); err != nil {
		t.Fatal(err)
	}
	if err := store.tryTransfer(a.ID, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	waitUpgradeAttempt(t, store, a.ID, "draining", func(x *UpgradeAttempt) bool { return x.ReceiverAccepting })
	waitConnCount(t, l, 1)

	// The previous generation exits; the candidate takes over the management
	// entry for queries about the attempt it now serves.
	exW.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(ctl); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("candidate never took over the management entry")
		}
		time.Sleep(2 * time.Millisecond)
	}
	resp, err := SendControl(ctl, ControlRequest{Op: "query", Attempt: a.ID})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Attempt == nil || !resp.Attempt.ReceiverAccepting || resp.Attempt.ReceiverGeneration != a.CandidateGeneration {
		t.Fatalf("candidate query = %+v", resp)
	}
	// Once the old generation is gone the candidate reports drain complete
	// rather than waiting on a generation that no longer exists.
	if _, _, err := store.completeAttempt(a.ID, EndNatural, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	drained, err := SendControl(ctl, ControlRequest{Op: "wait", Attempt: a.ID})
	if err != nil {
		t.Fatal(err)
	}
	if !drained.OK || drained.Status != "drained" || drained.Attempt == nil || !drained.Attempt.OldExited {
		t.Fatalf("candidate wait after old exit = %+v", drained)
	}
	queued.Close()
	waitConnCount(t, l, 0)
}

func TestCandidateReady__RejectsUnknownAttemptAndIncompatibleProtocol(t *testing.T) {
	socket := upgradeTestSocket(t)
	store := newRecordStore(socket, nil)
	l := newLifecycle(UnixOptions{Socket: socket, Version: "cand"})
	if err := l.candidateReady(&HandoffSpec{AttemptID: "missing", Generation: "g9"}); err == nil {
		t.Fatal("candidateReady accepted an unknown attempt")
	}
	a, err := store.startAttempt("g-old", "old", "cand", "/abs/candidate", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := l.candidateReady(&HandoffSpec{AttemptID: a.ID, Generation: "wrong-gen"}); err == nil {
		t.Fatal("candidateReady accepted a foreign generation")
	}
	if err := store.update(func(rec *lifecycleRecord) error {
		rec.attempt(a.ID).HandoverProtocol = 2
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := l.candidateReady(&HandoffSpec{AttemptID: a.ID, Generation: a.CandidateGeneration}); err == nil {
		t.Fatal("candidateReady accepted an incompatible handover protocol")
	}
	got, _ := store.readAttempt(a.ID)
	if got.Phase != PhaseRevoked || got.FailureStage != "candidate" || got.ReceiverGeneration != "g-old" {
		t.Fatalf("incompatible candidate = %+v, want revoked with old receiver", got)
	}
}
