// Command rsbx-tramp executes the supervisor's immutable captured request on
// the daemon. It reads only the fixed private gateway socket, then uses the
// fixed broker transport with inherited stdio. No environment or argv value
// selects a target, request channel or daemon transport.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"rsbx/internal/proto"
	"rsbx/internal/pty"
	"rsbx/internal/rpc"
	"rsbx/internal/sandbox"
)

func main() {
	code, err := run()
	if err != nil {
		os.Exit(failStatus(err, os.Stderr))
	}
	if err := exitGatewayStatus(code); err != nil {
		fmt.Fprintln(os.Stderr, "rsbx-tramp:", err)
		os.Exit(127)
	}
}

// failStatus reports why this proxy could not finish and returns the status
// the caller observes. A failed terminal handover has its own frozen status
// and line; every other failure keeps the proxy's 127.
func failStatus(err error, stderr io.Writer) int {
	if errors.Is(err, errTerminalHandbackFailed) {
		// The proxy's diagnostic travelled through the reserved session-local
		// stderr path; the client presents it once when the caller's stderr is
		// writable (C-15:205-215).
		return 125
	}
	fmt.Fprintln(stderr, "rsbx-tramp:", err)
	return 127
}

// entryExitWatch records and acts on the supervisor's t0 notification: the
// remote session context is cancelled immediately so the proxy starts the two
// C-15 steps without waiting for the remote job or the t0+28s escalation
// (M-3:75, C-15:209).
type entryExitWatch struct {
	seen atomic.Bool
}

func watchEntryExit(ctl handbackControl, ctxDone <-chan struct{}, cancel context.CancelFunc) *entryExitWatch {
	w := &entryExitWatch{}
	if ctl == nil {
		return w
	}
	go func() {
		select {
		case <-ctl.EntryExitSignal():
			w.seen.Store(true)
			cancel()
		case <-ctxDone:
		}
	}()
	return w
}

// run owns the local terminal until the remote command ends. Before returning
// it performs the three-step handback: restore the entry's mode, discard the
// pending input, and hand the foreground to the entry. A handback that cannot
// complete ends the session with the proxy failure status.
func run() (int, error) {
	req, err := sandbox.ReadGatewayRequest()
	if err != nil {
		return 0, err
	}
	terminal, err := configureGatewayTTY(req, os.Stdin, os.Stdout)
	if err != nil {
		return 0, err
	}
	// A terminal session's supervisor serves the session-local control
	// channel; a pipe session has none. The connection carries this
	// execution's registered identity, takeover claim, admission, credential
	// slot, result report and the reserved bounded diagnostic (M-3).
	if ctl, derr := sandbox.DialHandbackControl(); derr == nil {
		terminal.ctl = ctl
		defer ctl.Close()
	} else if terminal.captured != nil {
		return 0, derr
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entryExitSeen := watchEntryExit(terminal.ctl, ctx.Done(), cancel)
	terminal.syncForeground()
	terminal.startWatch()
	hooks := rpc.TerminalHooks{Interrupt: terminal.interrupt}
	if terminal.captured != nil {
		// A shell can hand a running job the terminal without resuming it, so
		// ownership is re-read while input is awaited, not only when a read
		// starts. Without a terminal there is nothing to re-read, and the wait
		// stays unbounded.
		hooks.BeforeWait = terminal.syncForeground
	}
	code, sessionErr := rpc.RunSessionContextBeforeRead(ctx,
		rpc.Target{Socket: sandbox.BrokerSock}, req, os.Stdin, os.Stdout, os.Stderr, hooks)
	if err := terminal.handback(handbackHooks{}); err != nil {
		return 0, err
	}
	if terminal.ctl != nil {
		if terminal.entryExit || entryExitSeen.seen.Load() {
			status := terminal.entryStatus
			if !terminal.entryExit {
				_, status = terminal.ctl.EntryExited()
			}
			if !terminal.tookOver() {
				terminal.writeNoTakeover()
			}
			return status, nil
		}
		if !terminal.tookOver() {
			// The normal exit path irreversibly closes this execution's
			// takeover admission; an execution that never actually took over
			// writes the no-handover credential before its normal exit.
			terminal.writeNoTakeover()
		}
	}
	return code, sessionErr
}

// configureGatewayTTY records the terminal a request inherits. The mode is the
// initiator's, captured before this proxy changes anything; a job started
// while another proxy holds the terminal inherits the entry's mode that the
// supervisor carried in the request, not the raw passthrough mode.
func configureGatewayTTY(req *proto.ExecReq, stdin, stdout *os.File) (*proxyTerminal, error) {
	entry := decodeSavedMode(req.Termios)
	req.TTY, req.Rows, req.Cols, req.Termios = false, 0, 0, nil
	terminal := &proxyTerminal{fd: stdin, entry: entry, entryGroup: parentGroup()}
	for _, stream := range [2]*os.File{stdin, stdout} {
		if stream == nil {
			return terminal, fmt.Errorf("missing inherited gateway stdio")
		}
		if _, err := unix.IoctlGetTermios(int(stream.Fd()), unix.TCGETS); err != nil {
			if errors.Is(err, unix.ENOTTY) {
				return terminal, nil
			}
			return terminal, fmt.Errorf("inspect gateway terminal: %w", err)
		}
	}
	size, err := unix.IoctlGetWinsize(int(stdin.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return terminal, fmt.Errorf("read gateway terminal size: %w", err)
	}
	captured, err := pty.Capture(stdin)
	if err != nil {
		return terminal, fmt.Errorf("read gateway terminal mode: %w", err)
	}
	req.TTY, req.Rows, req.Cols = true, size.Row, size.Col
	req.Termios = pty.Encode(pty.InitialMode(captured, entry))
	terminal.captured = captured
	return terminal, nil
}

// parentGroup names the process group that had the terminal before this
// proxy: the shell that started the job. A handback returns input ownership to
// it, because the shell cannot take it back until its wait for this process
// returns.
func parentGroup() int {
	group, err := unix.Getpgid(os.Getppid())
	if err != nil || group <= 1 {
		return 0
	}
	return group
}

// decodeSavedMode reads the entry's mode the supervisor carried in the
// captured request. It is only a hint: a request without one leaves the
// current mode authoritative.
func decodeSavedMode(body []byte) *unix.Termios {
	if len(body) == 0 {
		return nil
	}
	mode, err := pty.Decode(body)
	if err != nil {
		return nil
	}
	return mode
}

// proxyTerminal switches the local terminal to byte passthrough while this
// proxy owns the local foreground, and hands it back when the command ends.
//
// While the proxy owns the foreground the local line discipline must neither
// signal nor buffer: the remote pty owns line editing, echo and interrupt
// delivery, so a keypress reaches the remote exactly once as a byte. At
// handback the entry's mode returns, the proxy's queued input is discarded and
// the entry group takes the front in the frozen three-step order.
type proxyTerminal struct {
	fd       *os.File
	captured *unix.Termios // mode at initiation, before this proxy changed it
	entry    *unix.Termios // entry's mode carried by the supervisor; may be nil
	// entryGroup is the group that had the terminal before this proxy; 0 when
	// it could not be determined and the shell is left to take it back.
	entryGroup int
	mu         sync.Mutex
	restore    *unix.Termios // non-nil once this proxy owns the passthrough
	// held records that this proxy took the foreground at least once. A job
	// that never took it must not hand it back: the entry owns the terminal
	// from the start, so a mode or queue of its own stays untouched.
	held    bool
	stopped atomic.Bool
	// window is the handover's dedicated SIGINT reception path. The failed
	// branch never reads or drains it, so it is kept here for the tests to
	// observe that failure-path gate.
	window *windowSignals
	// watchStop ends the SIGCONT watcher, so nothing re-reads or rewrites the
	// terminal once the handover decided its final state.
	watchStop chan struct{}
	watchOnce sync.Once
	// ctl is the session-local handback control client; nil in local terminal
	// mechanics probes.
	ctl handbackControl
	// mono reads the shared monotonic clock; tests inject a fake.
	mono func() int64
	// takeoverSent records that the actual-takeover claim was confirmed.
	takeoverSent bool
	// entryExit/entryStatus record the entry-exit-first completion so run can
	// end with that numeric status.
	entryExit   bool
	entryStatus int
}

// handbackControl is the session-local control channel the proxy uses (M-3).
type handbackControl interface {
	Takeover(wait time.Duration) error
	Credential(v sandbox.HandbackCredential, budget time.Duration) error
	Report(result sandbox.HandbackResult, budget time.Duration) error
	Admit(budget time.Duration) (granted bool, entryStatus int, err error)
	Diagnostic(text string, budget time.Duration) error
	EntryExited() (bool, int)
	EntryExitTime() (hasT0 bool, t0 int64)
	EntryExitSignal() <-chan struct{}
	Done() <-chan struct{}
}

// syncForeground installs this proxy's byte passthrough whenever the terminal
// reports it as the input owner. Ownership is re-read rather than remembered:
// the shell can hand the terminal to a running job without resuming it, so a
// notification cannot be waited for, and a stopped job can come back with the
// shell's mode already restored. The session re-runs this while it waits for
// input, so the mode follows the ownership within one wait rather than once at
// startup.
func (t *proxyTerminal) syncForeground() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped.Load() || t.captured == nil || !pty.IsForeground(t.fd) {
		return
	}
	// Takeover is confirmed with the supervisor before any passthrough is
	// installed: an execution the supervisor does not know as taken over must
	// not be able to fail the handover without being able to latch it.
	if !t.confirmTakeoverLocked() {
		return
	}
	t.held = true
	current, err := pty.Capture(t.fd)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rsbx-tramp: read terminal mode:", err)
		return
	}
	if pty.IsPassthrough(current, t.captured) {
		t.restore = t.captured
		return
	}
	if err := pty.Apply(t.fd, pty.Passthrough(t.captured)); err != nil {
		fmt.Fprintln(os.Stderr, "rsbx-tramp: enter terminal passthrough:", err)
		return
	}
	t.restore = t.captured
}

// startWatch re-checks the handover the moment job control resumes this proxy,
// without waiting for the session's next re-read. stopWatch ends it for good.
func (t *proxyTerminal) startWatch() {
	if t.captured == nil {
		return
	}
	t.watchStop = make(chan struct{})
	go func() {
		cont := make(chan os.Signal, 1)
		signal.Notify(cont, syscall.SIGCONT)
		defer signal.Stop(cont)
		for {
			select {
			case <-cont:
				t.syncForeground()
			case <-t.watchStop:
				return
			}
		}
	}()
}

// stopWatch ends the SIGCONT watcher. A failed handover keeps the terminal in
// the state its last step left, and the watcher must not re-apply the
// passthrough after that decision.
func (t *proxyTerminal) stopWatch() {
	t.watchOnce.Do(func() {
		t.stopped.Store(true)
		if t.watchStop != nil {
			close(t.watchStop)
		}
	})
}

// interrupt returns the byte the local line discipline consumed when it raised
// sig, and installs the passthrough that keeps the local rules out of the next
// key. While this proxy owns the front the terminal must be in passthrough; if
// it still has ISIG, the key was interpreted locally and never reached the
// remote, so its byte is replayed for the remote's own mode to judge instead of
// becoming a second, client-side signal.
func (t *proxyTerminal) interrupt(sig syscall.Signal) ([]byte, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.captured == nil || !pty.IsForeground(t.fd) {
		return nil, false
	}
	if !t.confirmTakeoverLocked() {
		return nil, false
	}
	t.held = true
	current, err := pty.Capture(t.fd)
	if err != nil || current.Lflag&unix.ISIG == 0 {
		// Without local signal generation the terminal cannot have raised it,
		// so the signal keeps the meaning its sender gave it.
		return nil, false
	}
	var key int
	switch sig {
	case syscall.SIGINT:
		key = unix.VINTR
	case syscall.SIGQUIT:
		key = unix.VQUIT
	default:
		return nil, false
	}
	b := t.captured.Cc[key]
	if b == 0 {
		return nil, false
	}
	if err := pty.Apply(t.fd, pty.Passthrough(t.captured)); err != nil {
		fmt.Fprintln(os.Stderr, "rsbx-tramp: enter terminal passthrough:", err)
		return nil, false
	}
	t.restore = t.captured
	return []byte{b}, true
}

// The handover is three separate ioctls because Linux has no atomic mode,
// discard and foreground switch: restore the entry's mode (TCSETS), discard
// the pending input (TCFLSH TCIFLUSH), then hand the foreground to the entry
// group (TIOCSPGRP). Bytes queued under the passthrough leave with the final
// discard together with anything that arrived before it, and a byte arriving
// after the final discard is the entry's: it is already processed by the
// restored entry mode and is delivered to the entry once. TCSETSF does not
// replace the final discard — it clears the queue before writing the mode, so
// a byte arriving after the switch would survive it — and no step clears
// input after the final discard.
//
// SIGINT is received for the whole sequence by one dedicated handler: a
// window interrupt consumed by the entry's ISIG is generated for the process
// group that still owns the front, which is this proxy until the last step,
// and the default action would terminate it in the middle of the handover.
// The gateway cannot keep SIGINT blocked — the Go runtime unblocks it on
// every thread it starts — so the handler is the reception layer: it stages
// notifications in one user-space channel that nothing reads while the steps
// run, and the signal never reaches the session's cancel path, the entry or
// the remote. A failed handover leaves the handler and the staging untouched,
// so a late window interrupt cannot replace the frozen status with a signal
// death; a completed one stops forwarding and discards what was staged while
// the handler stays installed until the proxy exits.
//
// Every step re-reads ownership first and treats the kernel's foreground-group
// check on the ioctl itself as authoritative: an error (EINTR included) or a
// lost front fails the handover at that step and nothing further touches the
// terminal. The front move is the last step, so a foreground change after a
// completed handover is the entry's business and not a failure.
type handbackTerminal interface {
	OwnsForeground() bool
	RestoreEntryMode(mode *unix.Termios) error
	DiscardInput() error
	HandOver(group int) error
}

// handbackHooks marks the window boundaries for a test; production passes
// the zero value.
type handbackHooks struct {
	beforeMode    func()
	afterMode     func()
	checkDeadline func() error
	beforeDiscard func()
	afterDiscard  func()
	afterMove     func()
}

var errTerminalHandbackFailed = errors.New("terminal handback failed")
var errHandbackStepsDeadline = errors.New("handback steps deadline passed")

type handbackOutcomeKind uint8

const (
	handbackOutcomeNone handbackOutcomeKind = iota
	handbackOutcomeHandedBack
	handbackOutcomeEntryExited
)

type handbackOutcome struct {
	kind        handbackOutcomeKind
	entryStatus int
}

// restoreAndDiscard performs the two terminal steps that always complete,
// checking ownership before each: the entry's mode restore and the final
// input discard (C-15:205-215).
func restoreAndDiscard(term handbackTerminal, mode *unix.Termios, hooks handbackHooks) error {
	if !term.OwnsForeground() {
		return fmt.Errorf("%w: foreground is no longer this proxy's", errTerminalHandbackFailed)
	}
	if hooks.beforeMode != nil {
		hooks.beforeMode()
	}
	if err := term.RestoreEntryMode(mode); err != nil {
		return fmt.Errorf("%w: restore entry mode: %v", errTerminalHandbackFailed, err)
	}
	if hooks.afterMode != nil {
		hooks.afterMode()
	}
	// The mode restore may have crossed the t0+25s deadline: no final
	// discard (or any later step) may start once it has passed.
	if hooks.checkDeadline != nil {
		if err := hooks.checkDeadline(); err != nil {
			return err
		}
	}
	if !term.OwnsForeground() {
		return fmt.Errorf("%w: foreground changed before the final discard", errTerminalHandbackFailed)
	}
	if hooks.beforeDiscard != nil {
		hooks.beforeDiscard()
	}
	if err := term.DiscardInput(); err != nil {
		return fmt.Errorf("%w: discard pending input: %v", errTerminalHandbackFailed, err)
	}
	if hooks.afterDiscard != nil {
		hooks.afterDiscard()
	}
	return nil
}

// transferFront performs the foreground-transfer step once its admission was
// granted: ownership is re-checked and the entry group takes the front. It is
// never called when the entry exited before the admission.
func transferFront(term handbackTerminal, entryGroup int, hooks handbackHooks) error {
	if entryGroup > 0 && entryGroup != unix.Getpgrp() {
		if !term.OwnsForeground() {
			return fmt.Errorf("%w: foreground changed before the handover", errTerminalHandbackFailed)
		}
		if err := term.HandOver(entryGroup); err != nil {
			return fmt.Errorf("%w: hand over the foreground: %v", errTerminalHandbackFailed, err)
		}
	}
	if hooks.afterMove != nil {
		hooks.afterMove()
	}
	return nil
}

// handbackSteps performs the three terminal operations in the frozen order,
// checking ownership before each and failing at the first error. It is the
// local mechanics path without a supervisor (no admission); production runs
// the steps through handbackWithControl.
func handbackSteps(term handbackTerminal, mode *unix.Termios, entryGroup int, hooks handbackHooks) error {
	if err := restoreAndDiscard(term, mode, hooks); err != nil {
		return err
	}
	return transferFront(term, entryGroup, hooks)
}

func (t *proxyTerminal) OwnsForeground() bool {
	return t.fd != nil && pty.IsForeground(t.fd)
}

func (t *proxyTerminal) RestoreEntryMode(mode *unix.Termios) error {
	return pty.ApplyChecked(t.fd, mode)
}

func (t *proxyTerminal) DiscardInput() error {
	return pty.DiscardInputChecked(t.fd)
}

func (t *proxyTerminal) HandOver(group int) error {
	return pty.SetForegroundGroupChecked(int(t.fd.Fd()), group)
}

// handback performs the frozen handover. Without a supervisor it runs the
// three local steps. With one it restores the entry's mode and discards the
// pending input, requests the foreground-transfer admission from the
// supervisor (which decides it serially with the entry's exit event), and
// transfers the front only when admitted: an entry exit already available
// completes with the two steps and no transfer. The non-failure credential is
// written only after the steps and the notification path are closed (M-3).
// A real failure latches, records the bounded result report and the reserved
// diagnostic, and is returned for the frozen 125 exit.
func (t *proxyTerminal) handback(hooks handbackHooks) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	defer t.stopWatch()
	if t.captured == nil || !t.held {
		return nil
	}
	// A refused ioctl checks the foreground group and sends SIGTTOU to this
	// group; the handler keeps that from stopping the handover, and the
	// subscriptions are per window so no other caller inherits them.
	ttou := make(chan os.Signal, 8)
	signal.Notify(ttou, syscall.SIGTTOU)
	defer signal.Stop(ttou)
	// The window's reception path exists before the first mode write: once
	// the entry's ISIG is in force a keypress is generated for this still
	// foreground group, and the signal must not end the proxy or reach the
	// session, the entry or the remote.
	window := newWindowSignals()
	t.window = window
	var outcome handbackOutcome
	var err error
	if t.ctl == nil {
		err = handbackSteps(t, t.captured, t.entryGroup, hooks)
	} else {
		outcome, err = t.handbackWithControl(hooks)
	}
	if err != nil {
		// The failure latch never reads the staging, never waits for the
		// reception layer and never delivers a notification; the dedicated
		// handler and reception path stay active until the proxy exits at the
		// frozen status.
		return err
	}
	// A completed handover stops forwarding and confirms no forward can still
	// write (the staging mutex), and only then drains and discards what was
	// staged. The handler and reception path stay installed until the proxy
	// exits, so a later window interrupt is dropped by the reception layer
	// instead of taking the default action.
	window.stopForwarding()
	window.drain()
	t.restore = nil
	select {
	case <-ttou:
	default:
	}
	if t.ctl != nil && outcome.kind != handbackOutcomeNone {
		// The credential is written after the steps and the notification
		// close, inside the t0+25s deadline.
		if err := t.writeCredential(outcome); err != nil {
			return err
		}
	}
	return nil
}

// writeCredential writes the one-time non-failure credential into the result
// slot and sends the best-effort done notification. At or past t0+25s no
// credential is written; the proxy waits for the supervisor's escalation
// instead of exiting normally at 125 without one (M-3:75).
func (t *proxyTerminal) writeCredential(outcome handbackOutcome) error {
	hasT0, t0 := t.ctl.EntryExitTime()
	budget := time.Duration(sandbox.HandbackCredentialBudget(hasT0, t0, t.monoNow()))
	if budget <= 0 {
		<-t.ctl.Done()
		return errHandbackStepsDeadline
	}
	switch outcome.kind {
	case handbackOutcomeHandedBack:
		_ = t.ctl.Credential(sandbox.CredentialHandedBack, budget)
	case handbackOutcomeEntryExited:
		t.entryExit = true
		t.entryStatus = outcome.entryStatus
		_ = t.ctl.Credential(sandbox.CredentialEntryExited, budget)
	default:
		return nil
	}
	t.notifyDone()
	return nil
}

// handbackWithControl performs the handover against the supervisor's control
// channel and reports the actual result. It never decides a credential itself:
// the caller writes it after closing the notification path.
func (t *proxyTerminal) handbackWithControl(hooks handbackHooks) (handbackOutcome, error) {
	hooks.checkDeadline = func() error {
		if t.stepsDeadlineReached() {
			return errHandbackStepsDeadline
		}
		return nil
	}
	if t.stepsDeadlineReached() {
		return handbackOutcome{}, t.awaitStepsDeadline()
	}
	if err := restoreAndDiscard(t, t.captured, hooks); err != nil {
		if errors.Is(err, errHandbackStepsDeadline) {
			return handbackOutcome{}, t.awaitStepsDeadline()
		}
		t.recordFailure()
		return handbackOutcome{}, err
	}
	// One clock sample decides both the deadline and the admission budget:
	// a separate check cannot pass before t0+25s and then hand Admit a zero
	// budget when the deadline arrives before the second sample. At or past
	// the deadline no admission, transfer or credential runs; the proxy stays
	// alive for the supervisor's escalation decision.
	hasT0, t0 := t.ctl.EntryExitTime()
	budget := time.Duration(sandbox.HandbackAdmitBudget(hasT0, t0, t.monoNow()))
	if budget <= 0 {
		return handbackOutcome{}, t.awaitStepsDeadline()
	}
	granted, status, err := t.ctl.Admit(budget)
	if err != nil {
		// A control-channel timeout or disconnect is not a terminal handover
		// failure: it neither latches, reports failed, writes a diagnostic
		// nor writes a credential (M-3:60/75).
		return handbackOutcome{}, fmt.Errorf("handover admission: %w", err)
	}
	if !granted {
		// The entry exited before the handover admission: the two completed
		// steps stand, the foreground is never transferred and the execution
		// ends with the entry's numeric status.
		return handbackOutcome{kind: handbackOutcomeEntryExited, entryStatus: status}, nil
	}
	if t.stepsDeadlineReached() {
		return handbackOutcome{}, t.awaitStepsDeadline()
	}
	if err := transferFront(t, t.entryGroup, hooks); err != nil {
		t.recordFailure()
		return handbackOutcome{}, err
	}
	return handbackOutcome{kind: handbackOutcomeHandedBack}, nil
}

func (t *proxyTerminal) stepsDeadlineReached() bool {
	hasT0, t0 := t.ctl.EntryExitTime()
	return sandbox.HandbackStepsExpired(hasT0, t0, t.monoNow())
}

// awaitStepsDeadline blocks until the supervisor settles or kills this proxy:
// at t0+25s no further step or credential may run, and the supervisor's
// escalation decision at t0+28s owns the terminal result.
func (t *proxyTerminal) awaitStepsDeadline() error {
	<-t.ctl.Done()
	return errHandbackStepsDeadline
}

// writeNoTakeover records the one-time no-handover credential on the normal
// exit path when this execution never actually took over. The supervisor
// closes takeover admission when the slot is applied (M-3).
func (t *proxyTerminal) writeNoTakeover() {
	if t.ctl == nil {
		return
	}
	hasT0, t0 := t.ctl.EntryExitTime()
	budget := time.Duration(sandbox.HandbackCredentialBudget(hasT0, t0, t.monoNow()))
	if budget <= 0 {
		return
	}
	_ = t.ctl.Credential(sandbox.CredentialNoTakeover, budget)
	t.notifyDone()
}

// recordFailure records the real handback failure: the result report runs
// within the shared report budget (shared by send, retry and waiting; never
// extended and never followed by an opposite result) and the diagnostic goes
// through the reserved session-local stderr path within the t0+27s bound
// before the normal 125 exit. The supervisor's latch also reads the proxy's
// own exit event, so the decision does not depend on the report or its
// acknowledgement arriving.
func (t *proxyTerminal) recordFailure() {
	if t.ctl == nil {
		return
	}
	now := t.monoNow()
	hasT0, t0 := t.ctl.EntryExitTime()
	if deadline, allowed := sandbox.HandbackReportDeadline(hasT0, t0, now); allowed && deadline > now {
		_ = t.ctl.Report(sandbox.HandbackResultFailed, time.Duration(deadline-now))
	}
	now = t.monoNow()
	hasT0, t0 = t.ctl.EntryExitTime()
	if diagDeadline := sandbox.HandbackDiagnosticDeadline(hasT0, t0, now); diagDeadline > now {
		_ = t.ctl.Diagnostic(sandbox.HandbackFailedDiagnostic, time.Duration(diagDeadline-now))
	}
}

// notifyDone sends the result notification that a legal non-failure
// credential is readable. It is best effort inside the execution's budget:
// the decision reads the credential slot, never this notification.
func (t *proxyTerminal) notifyDone() {
	if t.ctl == nil {
		return
	}
	hasT0, t0 := t.ctl.EntryExitTime()
	budget := time.Duration(sandbox.HandbackCredentialBudget(hasT0, t0, t.monoNow()))
	if budget <= 0 {
		return
	}
	_ = t.ctl.Report(sandbox.HandbackResultDone, budget)
}

func (t *proxyTerminal) monoNow() int64 {
	if t.mono != nil {
		return t.mono()
	}
	return sandbox.HandbackMonoNow()
}

// confirmTakeoverLocked confirms the actual-takeover fact with the supervisor
// once this proxy first sees itself as the terminal foreground, before any
// passthrough is installed. The claim is sent while the proxy holds the front,
// so the supervisor verifies it against the live process instance rather than
// a final report; a failed confirmation leaves the terminal untouched.
func (t *proxyTerminal) confirmTakeoverLocked() bool {
	if t.ctl == nil {
		return true
	}
	if t.takeoverSent {
		return true
	}
	if err := t.ctl.Takeover(2 * time.Second); err != nil {
		return false
	}
	t.takeoverSent = true
	return true
}

// tookOver reports whether this execution ever actually held the terminal
// foreground (losing it later does not erase the takeover history).
func (t *proxyTerminal) tookOver() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.held
}

// exitGatewayStatus ends the proxy with the entry's own status. An interactive
// session returns the entry program's numeric exit state (C-15:205): the proxy
// exits normally and never turns that state into a signal death for itself,
// because doing so would require restoring SIGINT's default disposition, which
// the handover's dedicated handler keeps installed until the process exits
// (M-3:32). A negative protocol status is the pipe-session signal encoding
// (C-16) and is out of contract here; it is rejected explicitly rather than
// propagated.
func exitGatewayStatus(code int) error {
	if code < 0 {
		return fmt.Errorf("interactive session status %d is not a numeric exit state", code)
	}
	os.Exit(code)
	return nil
}
