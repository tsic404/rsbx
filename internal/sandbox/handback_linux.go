//go:build linux

package sandbox

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// HandbackFailureSock is the session-local control channel between the
// supervisor and the terminal proxy. Its frames carry the execution identity,
// the proxy's non-failure credential and result report, the foreground
// handover admission, the supervisor's entry-exit notification and the
// reserved bounded diagnostic path (M-3, C-15:205-215). It replaces the
// report/ACK exchange: the credential slot and the admission decision do not
// depend on an acknowledgement.
const HandbackFailureSock = "/dev/.rsbx-handback.sock"

// handbackFailureStatus is the client's status when the terminal handover
// fails or times out (C-15).
const handbackFailureStatus = 125

// handbackDiagLimit bounds the proxy's diagnostic text the reserved
// session-local stderr path accepts.
const handbackDiagLimit = 256

const (
	// HandbackFailedDiagnostic is the C-15 real-failure diagnostic text the
	// proxy writes into the reserved session-local stderr path and the client
	// presents once.
	HandbackFailedDiagnostic = "terminal handback failed\n"
	// HandbackTimeoutDiagnostic is the proxy wind-down timeout diagnostic.
	HandbackTimeoutDiagnostic = "terminal handback timed out\n"
)

// M-3 cleanup budgets on the shared monotonic clock (C-15:205-215).
const (
	// handbackReportWindowNs is how long after t0 a failed proxy may still
	// start its report (inclusive at exactly t0+16s).
	handbackReportWindowNs = int64(16 * time.Second)
	// handbackStepsDeadlineNs is the hard deadline for the terminal steps and
	// the result decision, and the hard cap for any report wait.
	handbackStepsDeadlineNs = int64(25 * time.Second)
	// handbackDiagWindowNs is the proxy's post-report diagnostic and exit
	// budget; with t0 it completes at latest at t0+27s.
	handbackDiagWindowNs = int64(2 * time.Second)
	// handbackEscalationNs is the only point at which the supervisor may
	// SIGKILL a still-live registered proxy instance. It is one second after
	// the proxy's latest completion point.
	handbackEscalationNs = int64(28 * time.Second)
	// handbackReportMaxNs is the maximum report attempt budget from the first
	// attempt, shared by connect, send, retry and waiting for the answer.
	handbackReportMaxNs = int64(10 * time.Second)
)

// HandbackMonoNow returns the shared monotonic clock reading in nanoseconds.
// Supervisor and proxy are on the same kernel, so the budgets above compare
// directly between them; unit tests pass explicit values instead.
func HandbackMonoNow() int64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return ts.Nano()
}

// HandbackReportDeadline returns the absolute monotonic deadline for a failed
// proxy's report started at detected and whether starting it is allowed at
// all. Past t0+16s the proxy writes its diagnostic and exits normally at 125
// without reporting; the supervisor latches from the real exit event. With t0
// the budget is capped by t0+25s so the decision completes on time. The
// returned deadline never moves once computed.
func HandbackReportDeadline(hasT0 bool, t0, detected int64) (deadline int64, allowed bool) {
	if !hasT0 {
		return detected + handbackReportMaxNs, true
	}
	if detected > t0+handbackReportWindowNs {
		return 0, false
	}
	deadline = detected + handbackReportMaxNs
	if hard := t0 + handbackStepsDeadlineNs; deadline > hard {
		deadline = hard
	}
	return deadline, true
}

// HandbackDiagnosticDeadline bounds the diagnostic write and normal exit after
// the report exchange ends (or was skipped): at most 2 seconds, and with t0
// no later than t0+27s.
func HandbackDiagnosticDeadline(hasT0 bool, t0, now int64) int64 {
	deadline := now + handbackDiagWindowNs
	if hasT0 {
		if hard := t0 + handbackStepsDeadlineNs + handbackDiagWindowNs; deadline > hard {
			deadline = hard
		}
	}
	return deadline
}

// HandbackEscalationDue reports whether the t0+28s escalation point has been
// reached. Before it, no cleanup signal may truncate a protected proxy.
func HandbackEscalationDue(hasT0 bool, t0, now int64) bool {
	return hasT0 && now >= t0+handbackEscalationNs
}

// HandbackCredential is the proxy's one-time non-failure credential in the
// session result slot bound to its execution identity.
type HandbackCredential uint8

const (
	// CredentialHandedBack: taken over, the three-step handover succeeded and
	// the notification cleanup completed (已交回).
	CredentialHandedBack HandbackCredential = 1
	// CredentialEntryExited: taken over, the entry exited before the handover
	// admission, and the remaining mode restore and final discard completed
	// without the foreground transfer (入口已退出).
	CredentialEntryExited HandbackCredential = 2
	// CredentialNoTakeover: on the normal exit path the admission was
	// irreversibly closed and this execution never actually took over
	// (无需交回).
	CredentialNoTakeover HandbackCredential = 3
)

// HandbackResult is the proxy's result report over the session-local channel.
type HandbackResult uint8

const (
	// HandbackResultDone only notifies that a legal non-failure credential is
	// readable in the slot.
	HandbackResultDone HandbackResult = 1
	// HandbackResultFailed is sent only after the proxy actually latched a
	// handback failure.
	HandbackResultFailed HandbackResult = 2
)

// Control frame kinds. Every frame is [kind:1][length:2 big-endian][payload].
const (
	frameWelcome    = byte(1)
	frameCredential = byte(2)
	frameReport     = byte(3)
	frameAdmit      = byte(4)
	frameTakeover   = byte(5)
	frameDiagnostic = byte(6)

	frameAck          = byte(10)
	frameAdmitOK      = byte(11)
	frameAdmitDeny    = byte(12)
	frameT0           = byte(13)
	frameTakeoverOK   = byte(14)
	frameTakeoverDeny = byte(15)
)

const maxHandbackFrame = 1024

func writeHandbackFrame(w io.Writer, kind byte, payload []byte) error {
	if len(payload) > maxHandbackFrame {
		return fmt.Errorf("handback frame too large")
	}
	var head [3]byte
	head[0] = kind
	binary.BigEndian.PutUint16(head[1:], uint16(len(payload)))
	if _, err := w.Write(head[:]); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}

func readHandbackFrame(r io.Reader) (byte, []byte, error) {
	var head [3]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(head[1:]))
	if n > maxHandbackFrame {
		return 0, nil, fmt.Errorf("handback frame too large: %d", n)
	}
	payload := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return head[0], payload, nil
}

func handbackIDPayload(id uint64) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], id)
	return b[:]
}

func handbackT0Payload(id uint64, status int, at int64) []byte {
	b := make([]byte, 17)
	binary.LittleEndian.PutUint64(b[:8], id)
	b[8] = byte(status)
	binary.LittleEndian.PutUint64(b[9:], uint64(at))
	return b
}

// handbackPeer is the supervisor's view of one proxy control connection.
type handbackPeer interface {
	write(kind byte, payload []byte) error
	Close()
}

// handbackConn is a connected proxy's control channel in the supervisor.
type handbackConn struct {
	conn   *net.UnixConn
	pid    int
	eof    chan struct{}
	wmu    sync.Mutex
	closed atomic.Bool
}

// EOF closes once every frame the proxy wrote before its connection ended has
// been handed to the main loop or applied to its result slot.
func (c *handbackConn) EOF() <-chan struct{} { return c.eof }

func (c *handbackConn) write(kind byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	return writeHandbackFrame(c.conn, kind, payload)
}

func (c *handbackConn) Close() {
	if c.closed.Swap(true) {
		return
	}
	_ = c.conn.Close()
}

type handbackEventKind uint8

const (
	handbackConnect handbackEventKind = 1
	handbackMessage handbackEventKind = 2
	handbackClosed  handbackEventKind = 3
)

// handbackEvent is one control-channel event forwarded to the supervisor's
// main loop, which owns all coordination state.
type handbackEvent struct {
	kind    handbackEventKind
	pid     int
	conn    handbackPeer
	msg     byte
	payload []byte
}

// handbackServer accepts proxy control connections on the session-local path.
// It authenticates the peer by kernel credentials and forwards control and
// report frames to the main loop. The credential slot and the reserved
// diagnostic are applied directly by the connection reader so a proxy's own
// exit event cannot overtake a write that already reached the kernel (M-3).
type handbackServer struct {
	listener *net.UnixListener
	uid, gid uint32
	events   chan<- handbackEvent
	coord    *handbackCoordinator
	mu       sync.Mutex
	closed   bool
	conns    map[*handbackConn]struct{}
	wg       sync.WaitGroup
	once     sync.Once
}

func newHandbackServer(path string, events chan<- handbackEvent) (*handbackServer, error) {
	return newHandbackServerFor(path, events, nil)
}

func newHandbackServerFor(path string, events chan<- handbackEvent, coord *handbackCoordinator) (*handbackServer, error) {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("listen for handback control: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		listener.Close()
		return nil, fmt.Errorf("protect handback control socket: %w", err)
	}
	s := &handbackServer{
		listener: listener,
		uid:      uint32(os.Getuid()),
		gid:      uint32(os.Getgid()),
		events:   events,
		coord:    coord,
		conns:    make(map[*handbackConn]struct{}),
	}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

func (s *handbackServer) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.AcceptUnix()
		if err != nil {
			return
		}
		peer, err := gatewayPeerCredentials(conn)
		if err != nil || peer.Uid != s.uid || peer.Gid != s.gid || peer.Pid <= 0 {
			conn.Close()
			continue
		}
		hc := &handbackConn{conn: conn, pid: int(peer.Pid), eof: make(chan struct{})}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			hc.Close()
			return
		}
		s.conns[hc] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.read(hc)
	}
}

func (s *handbackServer) read(hc *handbackConn) {
	defer s.wg.Done()
	defer close(hc.eof)
	defer func() {
		hc.Close()
		s.mu.Lock()
		delete(s.conns, hc)
		s.mu.Unlock()
	}()
	s.events <- handbackEvent{kind: handbackConnect, pid: hc.pid, conn: hc}
	for {
		kind, payload, err := readHandbackFrame(hc.conn)
		if err != nil {
			select {
			case s.events <- handbackEvent{kind: handbackClosed, pid: hc.pid, conn: hc}:
			default:
			}
			return
		}
		if s.coord != nil {
			switch kind {
			case frameCredential:
				s.coord.applyCredential(hc.pid, hc, payload)
				continue
			case frameDiagnostic:
				s.coord.applyDiagnostic(hc.pid, hc, payload)
				continue
			}
		}
		s.events <- handbackEvent{kind: handbackMessage, pid: hc.pid, conn: hc, msg: kind, payload: payload}
	}
}

func (s *handbackServer) Close() error {
	s.once.Do(func() {
		s.mu.Lock()
		s.closed = true
		_ = s.listener.Close()
		for c := range s.conns {
			c.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	})
	return nil
}

// proxyExec is one registered proxy execution. The supervisor creates it at
// the committed exec decision before the process may take over the terminal.
// Its identifier is session-unique and never reused; it is bound to the live
// process instance and its own kernel exit event, never to a bare PID, a
// process group, the entry role or a terminal-mode snapshot owner.
type proxyExec struct {
	id        uint64
	pid       int
	pidfd     int
	conn      handbackPeer
	connEOF   <-chan struct{}
	takenOver bool
	// credSubmitted records that the one-time non-failure credential write
	// happened; cred is its value. Validity is recorded when the write is
	// applied against the phase already reached: a write made before the
	// required steps and notification close cannot become valid later (M-3).
	credSubmitted bool
	cred          HandbackCredential
	credValid     bool

	admitted        bool
	admissionClosed bool
	settled         bool

	failedReported bool
	doneReported   bool
	diagReceived   bool
	diagText       string
}

// handbackCoordinator is the supervisor's session state machine (M-3). It is
// owned by the tracer's main loop: every event (connection, message, exit,
// entry exit, escalation) is applied in order on that goroutine, so takeover,
// admission, credentials, reports and settlement are serialized with the
// entry's exit event. Timing uses the shared monotonic clock through now.
type handbackCoordinator struct {
	mu         sync.Mutex
	now        func() int64
	terminalFD int
	// foreground verifies the proxy's process group is the terminal's current
	// foreground group; tests inject a fake, production uses terminalFD.
	foregroundFn func(pid int) bool
	// t0Notify reports the first entry-exit t0 to the session client once, on
	// the shared monotonic clock; pipe sessions leave it nil.
	t0Notify func(at int64)
	// cleanupNotify reports the monotonic endpoint of the supervisor's
	// post-escalation cleanup grace once escalation has finished; the client
	// extends its outer cancel fallback to follow this actual endpoint.
	cleanupNotify func(end int64)
	// cleanupStartedNotify reports that the supervisor issued the final
	// straggler cleanup signal; the outer cancel watcher then yields to the
	// terminal frame and supervisor exit instead of SIGKILLing PID 1.
	cleanupStartedNotify func()
	// openPidfd and sendPidfd bind takeover and escalation to the registered
	// process instance. Tests inject handle-open and signal-delivery failures;
	// production uses the pidfd syscalls and never falls back to a bare PID.
	openPidfd func(pid, flags int) (int, error)
	sendPidfd func(pidfd int, sig unix.Signal, info *unix.Siginfo, flags int) error
	nextID    uint64
	regs      map[int]*proxyExec
	byID      map[uint64]*proxyExec
	live      []*proxyExec

	entryExited bool
	entryStatus int
	t0          int64
	hasT0       bool

	failure     bool
	failureExec *proxyExec
	timeout     bool
	timeoutExec *proxyExec

	diagReceived bool
	diagText     string
}

func newHandbackCoordinator(now func() int64, terminalFD int) *handbackCoordinator {
	if now == nil {
		now = HandbackMonoNow
	}
	return &handbackCoordinator{
		now:        now,
		terminalFD: terminalFD,
		openPidfd:  unix.PidfdOpen,
		sendPidfd:  unix.PidfdSendSignal,
		regs:       make(map[int]*proxyExec),
		byID:       make(map[uint64]*proxyExec),
	}
}

func (c *handbackCoordinator) current() int64 {
	if c.now == nil {
		return HandbackMonoNow()
	}
	return c.now()
}

func (c *handbackCoordinator) hasRegistration(pid int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.regs[pid]
	return ok
}

// applyCredential stores the one-time credential the connection reader saw
// before the proxy exited. It is independent of the report channel and its
// acknowledgement; validity is fixed at write time from the phase already
// reached, so an early write can never become valid after a later step (M-3).
func (c *handbackCoordinator) applyCredential(pid int, conn handbackPeer, payload []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.regs[pid]
	if e == nil || e.settled || conn == nil || e.conn != conn || len(payload) < 8 {
		return
	}
	if binary.LittleEndian.Uint64(payload[:8]) != e.id {
		return
	}
	c.applyCredentialLocked(e, payload)
}

func (c *handbackCoordinator) applyCredentialLocked(e *proxyExec, payload []byte) {
	if len(payload) < 9 || e.credSubmitted {
		return
	}
	e.credSubmitted = true
	e.cred = HandbackCredential(payload[8])
	switch e.cred {
	case CredentialHandedBack:
		e.credValid = e.takenOver && e.admitted && !c.failure
	case CredentialEntryExited:
		e.credValid = e.takenOver && !e.admitted && c.entryExited && e.admissionClosed
	case CredentialNoTakeover:
		if !e.takenOver {
			e.credValid = true
			e.admissionClosed = true
		}
	}
}

// applyDiagnostic stores the proxy's bounded reserved diagnostic on the
// connection reader, independent of report events and acknowledgements.
func (c *handbackCoordinator) applyDiagnostic(pid int, conn handbackPeer, payload []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.regs[pid]
	if e == nil || e.settled || conn == nil || e.conn != conn || len(payload) < 8 {
		return
	}
	if binary.LittleEndian.Uint64(payload[:8]) != e.id {
		return
	}
	c.applyDiagnosticLocked(e, payload)
}

func (c *handbackCoordinator) applyDiagnosticLocked(e *proxyExec, payload []byte) {
	if len(payload) < 8 || binary.LittleEndian.Uint64(payload[:8]) != e.id {
		return
	}
	text := string(payload[8:])
	if len(text) > handbackDiagLimit {
		text = text[:handbackDiagLimit]
	}
	if !e.diagReceived {
		e.diagReceived = true
		e.diagText = text
	}
	if !c.diagReceived {
		c.diagReceived = true
		c.diagText = text
	}
}

// activeProxies returns the number of live registered process instances (not
// yet settled by their exit event).
func (c *handbackCoordinator) activeProxies() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, e := range c.live {
		if !e.settled {
			n++
		}
	}
	return n
}

// protectedPIDs lists the live registered proxy instances that must not be
// truncated by a cleanup signal before t0+28s.
func (c *handbackCoordinator) protectedPIDs() map[int]bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[int]bool)
	for _, e := range c.live {
		if !e.settled {
			out[e.pid] = true
		}
	}
	return out
}

func (c *handbackCoordinator) isForeground(pid int) bool {
	if c.foregroundFn != nil {
		return c.foregroundFn(pid)
	}
	if c.terminalFD < 0 {
		return false
	}
	group, err := unix.Getpgid(pid)
	if err != nil || group <= 1 {
		return false
	}
	fg, err := unix.IoctlGetInt(c.terminalFD, unix.TIOCGPGRP)
	if err != nil {
		return false
	}
	return fg == group
}

// register records one proxy execution before it is allowed to take over the
// terminal. It gets a session-unique identifier never reused, an initial
// not-taken-over state and an empty credential slot. The registration binds
// the live process instance (its pid while it lives) to the kernel exit event
// the tracer will consume for that instance.
func (c *handbackCoordinator) register(pid int) *proxyExec {
	c.mu.Lock()
	defer c.mu.Unlock()
	if old := c.regs[pid]; old != nil {
		// A previous execution of the same live pid that did not settle is
		// closed as no longer owning the identity: a later job reusing the
		// pid starts from not-taken-over.
		c.settle(old, false, 0, c.current())
	}
	open := c.openPidfd
	if open == nil {
		open = unix.PidfdOpen
	}
	pidfd, err := open(pid, 0)
	if err != nil {
		pidfd = -1
	}
	c.nextID++
	e := &proxyExec{id: c.nextID, pid: pid, pidfd: pidfd, admissionClosed: c.entryExited}
	c.regs[pid] = e
	c.byID[e.id] = e
	c.live = append(c.live, e)
	return e
}

// entryExit records the supervisor's first exit event for the entry process
// instance (t0 on the monotonic clock). Admission is closed for every live
// registered proxy and each is told the point immediately so it stops
// passthrough and completes C-15 without waiting for its remote job.
func (c *handbackCoordinator) entryExit(status int, at int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entryExited {
		return
	}
	c.entryExited = true
	c.entryStatus = status
	c.t0 = at
	c.hasT0 = true
	if c.t0Notify != nil {
		c.t0Notify(at)
	}
	for _, e := range c.live {
		if e.settled {
			continue
		}
		e.admissionClosed = true
		if e.conn != nil {
			_ = e.conn.write(frameT0, handbackT0Payload(e.id, status, at))
		}
	}
}

// validNonFailure reports whether the execution's credential slot holds a
// legal non-failure credential. Validity was fixed when the write was
// applied, against the phase reached then; an illegal early write is treated
// as no credential and cannot mask a real failure.
func (c *handbackCoordinator) validNonFailure(e *proxyExec) bool {
	return e.credSubmitted && e.credValid
}

// handleEvent applies one control-channel event on the main loop.
func (c *handbackCoordinator) handleEvent(ev handbackEvent) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch ev.kind {
	case handbackConnect:
		e := c.regs[ev.pid]
		if e == nil || e.settled || e.conn != nil {
			ev.conn.Close()
			return
		}
		e.conn = ev.conn
		if ec, ok := ev.conn.(interface{ EOF() <-chan struct{} }); ok {
			e.connEOF = ec.EOF()
		}
		if err := ev.conn.write(frameWelcome, handbackIDPayload(e.id)); err != nil {
			e.conn = nil
			ev.conn.Close()
			return
		}
		if c.entryExited {
			_ = ev.conn.write(frameT0, handbackT0Payload(e.id, c.entryStatus, c.t0))
		}
	case handbackClosed:
		if e := c.regs[ev.pid]; e != nil && e.conn == ev.conn {
			e.conn = nil
		}
		ev.conn.Close()
	case handbackMessage:
		c.handleMessage(ev)
	}
}

func (c *handbackCoordinator) handleMessage(ev handbackEvent) {
	e := c.regs[ev.pid]
	if e == nil || e.settled || ev.conn == nil || e.conn != ev.conn || len(ev.payload) < 8 {
		return
	}
	if binary.LittleEndian.Uint64(ev.payload[:8]) != e.id {
		// Wrong identity: the report or credential must not change any state.
		return
	}
	switch ev.msg {
	case frameTakeover:
		// A latched real failure forbids every later terminal ioctl; after
		// the entry exited, after a no-handover write or once a credential
		// was written, new takeover claims are refused (M-3:75). Without a
		// pidfd there is no escalation handle, so takeover is refused rather
		// than falling back to a bare PID.
		if e.pidfd < 0 || c.failure || c.entryExited || e.admissionClosed || e.credSubmitted {
			_ = e.conn.write(frameTakeoverDeny, handbackIDPayload(e.id))
			return
		}
		if !e.takenOver {
			if !c.isForeground(ev.pid) {
				_ = e.conn.write(frameTakeoverDeny, handbackIDPayload(e.id))
				return
			}
			e.takenOver = true
		}
		_ = e.conn.write(frameTakeoverOK, handbackIDPayload(e.id))
	case frameCredential:
		// Production applies credential frames on the connection reader;
		// direct event tests go through the same write-time validation.
		c.applyCredentialLocked(e, ev.payload)
	case frameAdmit:
		// The admission request confirms takeover only while takeover is
		// still admitted, the execution has an escalation handle and the
		// proxy holds the front.
		if !e.takenOver && e.pidfd >= 0 && !c.failure && !c.entryExited && !e.admissionClosed && c.isForeground(ev.pid) {
			e.takenOver = true
		}
		if e.admitted {
			_ = e.conn.write(frameAdmitOK, handbackIDPayload(e.id))
			return
		}
		if e.pidfd < 0 || e.admissionClosed || c.entryExited || !e.takenOver || c.failure {
			e.admissionClosed = true
			_ = e.conn.write(frameAdmitDeny, append(handbackIDPayload(e.id), byte(c.entryStatus)))
			return
		}
		e.admitted = true
		_ = e.conn.write(frameAdmitOK, handbackIDPayload(e.id))
	case frameReport:
		if len(ev.payload) < 9 {
			return
		}
		res := HandbackResult(ev.payload[8])
		ok := c.recordReport(e, res)
		payload := append(handbackIDPayload(e.id), byte(res), boolByte(ok))
		_ = e.conn.write(frameAck, payload)
	case frameDiagnostic:
		c.applyDiagnosticLocked(e, ev.payload)
	}
}

func boolByte(v bool) byte {
	if v {
		return 1
	}
	return 0
}

// recordReport validates and records a result report. The record stands
// before the acknowledgement and regardless of whether the acknowledgement
// arrives. Duplicate identical reports are idempotently acknowledged;
// conflicting, wrong-identity or already-settled reports change nothing.
func (c *handbackCoordinator) recordReport(e *proxyExec, res HandbackResult) bool {
	switch res {
	case HandbackResultFailed:
		// Consistent only for a taken-over execution with no legal
		// non-failure credential; the real latch may be recorded once.
		if !e.takenOver || c.validNonFailure(e) {
			return false
		}
		if e.failedReported {
			return true
		}
		e.failedReported = true
		if !c.failure {
			c.failure = true
			c.failureExec = e
		}
		return true
	case HandbackResultDone:
		// done only reports that a legal non-failure credential is readable.
		if !c.validNonFailure(e) || e.failedReported {
			return false
		}
		if e.doneReported {
			return true
		}
		e.doneReported = true
		return true
	}
	return false
}

// exitEvent consumes a proxy's own kernel exit event and settles the
// execution. A taken-over proxy that ends with a normal exit 125 and no legal
// non-failure credential can only be the handback's own failure; its report
// need not have arrived. The entry's status is never used here. Before the
// verdict the reader is joined at connection EOF, so any credential or
// diagnostic written before the exit is applied first (M-3).
func (c *handbackCoordinator) exitEvent(pid int, normal bool, status int) {
	c.mu.Lock()
	e := c.regs[pid]
	if e == nil || e.settled {
		c.mu.Unlock()
		return
	}
	eof := e.connEOF
	c.mu.Unlock()
	if eof != nil {
		<-eof
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e = c.regs[pid]
	if e == nil || e.settled {
		return
	}
	if normal && status == handbackFailureStatus && e.takenOver && !c.validNonFailure(e) {
		if !c.failure {
			c.failure = true
			c.failureExec = e
		}
		if !e.failedReported {
			e.failedReported = true
		}
	}
	c.settle(e, normal, status, c.current())
}

// settle closes the execution: the registration and job-level record are
// cleared, the control connection is closed and the identity maps forget the
// execution, so late reports from that identity are rejected and a later job
// reusing the PID starts from not-taken-over. A latched session failure stays
// until the client receives the final result. The coordinator lock is held.
func (c *handbackCoordinator) settle(e *proxyExec, normal bool, status int, at int64) {
	if e.settled {
		return
	}
	e.settled = true
	if e.conn != nil {
		e.conn.Close()
		e.conn = nil
	}
	if e.pidfd >= 0 {
		_ = unix.Close(e.pidfd)
		e.pidfd = -1
	}
	delete(c.regs, e.pid)
	delete(c.byID, e.id)
}

// escalationTarget binds one escalation decision to the registered process
// instance through its pidfd: signal delivery through it cannot reach a
// different process that later reuses the numeric pid.
type escalationTarget struct {
	id    uint64
	pid   int
	pidfd int
}

// pidfdExited reports whether the bound process instance has already exited.
// Its exit report may still be in flight to the main loop; it must not be
// classified as a live escalation target or receive a signal through a reused
// pid.
func pidfdExited(fd int) bool {
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 0)
	return err == nil && n > 0 && fds[0].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLERR) != 0
}

// escalationTargetsLocked returns the still-live registered process instances
// to SIGKILL, each bound to its pidfd. An instance without a pidfd is not a
// takeover candidate and is skipped; an instance that already exited (even
// before its waiter report reaches this goroutine) is skipped so its numeric
// pid cannot be reused as an escalation target.
func (c *handbackCoordinator) escalationTargetsLocked() []escalationTarget {
	var kill []escalationTarget
	for _, e := range c.live {
		if e.settled || e.pidfd < 0 {
			continue
		}
		if pidfdExited(e.pidfd) {
			continue
		}
		kill = append(kill, escalationTarget{id: e.id, pid: e.pid, pidfd: e.pidfd})
	}
	return kill
}

// escalationTargets applies the t0+28s decision without recording timeouts;
// the caller records the timeout for each target only after the signal
// outcome distinguishes a live instance from one that exited meanwhile.
func (c *handbackCoordinator) escalationTargets() []escalationTarget {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.escalationTargetsLocked()
}

// notifyCleanup reports the actual cleanup-grace endpoint to the client
// watcher after escalation finishes; the outer deadline follows this value
// with its settle margin.
func (c *handbackCoordinator) notifyCleanup(end int64) {
	c.mu.Lock()
	cb := c.cleanupNotify
	c.mu.Unlock()
	if cb != nil {
		cb(end)
	}
}

// notifyCleanupStarted reports the start of final straggler cleanup to the
// client watcher, which must let PID 1 finish reaping and write the terminal.
func (c *handbackCoordinator) notifyCleanupStarted() {
	c.mu.Lock()
	cb := c.cleanupStartedNotify
	c.mu.Unlock()
	if cb != nil {
		cb()
	}
}

// escalationTimeout records the timeout terminal for one target whose signal
// was delivered (or could not be delivered to a still-live instance).
func (c *handbackCoordinator) escalationTimeout(target escalationTarget) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.byID[target.id]
	if e == nil || e.settled || e.pidfd != target.pidfd {
		return
	}
	if e.takenOver && !c.failure {
		c.timeout = true
		c.timeoutExec = e
	}
}

// signalEscalation sends SIGKILL through the bound pidfd. An already-exited
// instance (ESRCH or a pidfd that reports exit) is not a timeout target and
// records nothing; a still-live instance whose signal failed records the
// timeout and returns the error so the caller does not silently leave it
// running without a terminal result.
func (c *handbackCoordinator) signalEscalation(target escalationTarget) error {
	if target.pidfd < 0 {
		return nil
	}
	send := c.sendPidfd
	if send == nil {
		send = unix.PidfdSendSignal
	}
	var err error
	for {
		err = send(target.pidfd, unix.SIGKILL, nil, 0)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err == nil {
		c.escalationTimeout(target)
		return nil
	}
	if errors.Is(err, unix.ESRCH) || pidfdExited(target.pidfd) {
		return nil
	}
	c.escalationTimeout(target)
	return fmt.Errorf("escalate registered proxy %d: %w", target.pid, err)
}

// finalOutcome returns the session final result: category, numeric status and
// whether the proxy left a complete reserved diagnostic. Precedence is real
// handback failure > wind-down timeout > normal end.
func (c *handbackCoordinator) finalOutcome(entryCode int) (handbackFinal, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failure {
		diag := c.failureExec != nil && c.failureExec.diagReceived && c.failureExec.diagText != ""
		text := ""
		if diag {
			text = c.failureExec.diagText
		}
		return handbackFinal{category: handbackCategoryFailed, status: handbackFailureStatus, proxyDiagnostic: diag, diagText: text}, true
	}
	if c.timeout {
		return handbackFinal{category: handbackCategoryTimeout, status: handbackFailureStatus}, true
	}
	return handbackFinal{category: handbackCategoryNormal, status: entryCode}, false
}

// sessionStatus is the numeric status for a session whose final result was
// already decided by the coordinator.
func (c *handbackCoordinator) sessionStatus(entryCode int) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failure || c.timeout {
		return handbackFailureStatus
	}
	return entryCode
}

// handbackFinal is the supervisor's final result delivered to the client on
// the dedicated result channel. Neither stderr text nor the raw exit code can
// replace it (M-3).
type handbackFinal struct {
	category        byte
	status          int
	proxyDiagnostic bool
	diagText        string
}

const (
	handbackCategoryNormal  = byte(0)
	handbackCategoryFailed  = byte(1)
	handbackCategoryTimeout = byte(2)
)

// writeHandbackFinal delivers the final result on the client channel. A
// complete proxy diagnostic travels with the failed category so the client
// presents it once; otherwise the client supplements the fixed failure line.
func writeHandbackFinal(fd int, f handbackFinal) {
	if fd < specFD {
		return
	}
	b := []byte{f.category, byte(f.status), 0}
	if f.proxyDiagnostic && f.diagText != "" {
		text := f.diagText
		if len(text) > handbackDiagLimit {
			text = text[:handbackDiagLimit]
		}
		b[2] = 1
		var n [2]byte
		binary.BigEndian.PutUint16(n[:], uint16(len(text)))
		b = append(b, n[:]...)
		b = append(b, text...)
	}
	marker := os.NewFile(uintptr(fd), "handback-final")
	_, _ = marker.Write(b)
}

// readHandbackFinal reads the final result after the supervisor exits; its
// write end closes with that exit, so the read ends without waiting elsewhere.
func readHandbackFinal(r *os.File) (handbackFinal, bool) {
	var b [3]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return handbackFinal{}, false
	}
	f := handbackFinal{category: b[0], status: int(b[1]), proxyDiagnostic: b[2] == 1}
	if f.proxyDiagnostic {
		var n [2]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return handbackFinal{}, false
		}
		size := int(binary.BigEndian.Uint16(n[:]))
		if size > handbackDiagLimit {
			return handbackFinal{}, false
		}
		text := make([]byte, size)
		if _, err := io.ReadFull(r, text); err != nil {
			return handbackFinal{}, false
		}
		f.diagText = string(text)
	}
	return f, true
}

// HandbackControl is the proxy's client of the session-local control channel.
// The supervisor greets it with its registered execution identifier; the
// proxy then claims actual takeover, requests the foreground handover
// admission, writes its one-time non-failure credential and reports its
// result. The supervisor's entry-exit notification arrives asynchronously
// over the same connection.
type HandbackControl struct {
	conn   *net.UnixConn
	execID uint64
	wmu    sync.Mutex

	mu          sync.Mutex
	entryExited bool
	entryStatus int
	t0          int64
	hasT0       bool

	t0Ch          chan struct{}
	takeoverReply chan error
	admitCh       chan handbackAdmitReply
	ackCh         chan handbackAck
	done          chan struct{}
}

type handbackAdmitReply struct {
	granted     bool
	entryStatus int
}

type handbackAck struct {
	result HandbackResult
	ok     bool
}

// DialHandbackControl connects to the session supervisor and reads the
// execution identifier it assigned to this proxy execution before takeover.
func DialHandbackControl() (*HandbackControl, error) {
	return DialHandbackControlAt(HandbackFailureSock, 5*time.Second)
}

// DialHandbackControlAt connects to the control socket at path.
func DialHandbackControlAt(sock string, timeout time.Duration) (*HandbackControl, error) {
	conn, err := net.DialTimeout("unix", sock, timeout)
	if err != nil {
		return nil, fmt.Errorf("connect to handback control: %w", err)
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		conn.Close()
		return nil, fmt.Errorf("handback control is not a unix connection")
	}
	_ = uc.SetReadDeadline(time.Now().Add(timeout))
	kind, payload, err := readHandbackFrame(uc)
	if err != nil || kind != frameWelcome || len(payload) < 8 {
		uc.Close()
		return nil, fmt.Errorf("handback control greeting failed")
	}
	_ = uc.SetReadDeadline(time.Time{})
	c := &HandbackControl{
		conn:          uc,
		execID:        binary.LittleEndian.Uint64(payload[:8]),
		t0Ch:          make(chan struct{}),
		takeoverReply: make(chan error, 8),
		admitCh:       make(chan handbackAdmitReply, 8),
		ackCh:         make(chan handbackAck, 8),
		done:          make(chan struct{}),
	}
	go c.readLoop()
	return c, nil
}

// ExecID returns the session-unique execution identifier the supervisor
// assigned to this proxy execution.
func (c *HandbackControl) ExecID() uint64 { return c.execID }

// writeWithin bounds one control frame by the remaining phase budget, never
// by a fixed write timeout that could outlast the budget (M-3:75).
func (c *HandbackControl) writeWithin(kind byte, payload []byte, budget time.Duration) error {
	if budget <= 0 {
		return fmt.Errorf("handback control write budget exhausted")
	}
	if c.conn == nil {
		return fmt.Errorf("handback control not connected")
	}
	d := budget
	if d > 2*time.Second {
		d = 2 * time.Second
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(d))
	return writeHandbackFrame(c.conn, kind, payload)
}

func (c *HandbackControl) readLoop() {
	defer close(c.done)
	for {
		kind, payload, err := readHandbackFrame(c.conn)
		if err != nil {
			return
		}
		if len(payload) < 8 || binary.LittleEndian.Uint64(payload[:8]) != c.execID {
			continue
		}
		switch kind {
		case frameT0:
			if len(payload) >= 17 {
				status := int(payload[8])
				t0 := int64(binary.LittleEndian.Uint64(payload[9:17]))
				c.mu.Lock()
				if !c.entryExited {
					c.entryExited = true
					c.entryStatus = status
					c.t0 = t0
					c.hasT0 = true
					close(c.t0Ch)
				}
				c.mu.Unlock()
			}
		case frameTakeoverOK:
			select {
			case c.takeoverReply <- nil:
			default:
			}
		case frameTakeoverDeny:
			select {
			case c.takeoverReply <- fmt.Errorf("takeover refused"):
			default:
			}
		case frameAdmitOK:
			c.admitCh <- handbackAdmitReply{granted: true}
		case frameAdmitDeny:
			status := 0
			if len(payload) >= 9 {
				status = int(payload[8])
			}
			c.admitCh <- handbackAdmitReply{granted: false, entryStatus: status}
		case frameAck:
			if len(payload) >= 10 {
				c.ackCh <- handbackAck{result: HandbackResult(payload[8]), ok: payload[9] == 1}
			}
		}
	}
}

// Takeover claims that this execution actually took over the local terminal.
// The supervisor verifies the process group is the terminal foreground before
// confirming; the claim is sent while the proxy still holds the front.
func (c *HandbackControl) Takeover(wait time.Duration) error {
	if wait <= 0 {
		return fmt.Errorf("takeover budget exhausted")
	}
	if err := c.writeWithin(frameTakeover, handbackIDPayload(c.execID), wait); err != nil {
		return err
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case err := <-c.takeoverReply:
		return err
	case <-timer.C:
		return fmt.Errorf("takeover not confirmed")
	case <-c.done:
		return fmt.Errorf("handback control closed")
	}
}

// Credential writes the one-time non-failure credential into the session
// result slot bound to this execution identity. It does not wait for an
// acknowledgement: the slot is the supervisor's record and is read after exit.
func (c *HandbackControl) Credential(v HandbackCredential, budget time.Duration) error {
	payload := append(handbackIDPayload(c.execID), byte(v))
	return c.writeWithin(frameCredential, payload, budget)
}

// Report sends the result within one common deadline. The same result may be
// resent idempotently while the budget lasts; it never sends the opposite
// result and does not extend its deadline.
func (c *HandbackControl) Report(result HandbackResult, budget time.Duration) error {
	payload := append(handbackIDPayload(c.execID), byte(result))
	monoEnd := HandbackMonoNow() + int64(budget)
	for {
		now := HandbackMonoNow()
		end := monoEnd
		if hasT0, t0 := c.EntryExitTime(); hasT0 {
			if hard := t0 + handbackStepsDeadlineNs; hard < end {
				end = hard
			}
		}
		rem := end - now
		if rem <= 0 {
			return fmt.Errorf("report budget exhausted")
		}
		if err := c.writeWithin(frameReport, payload, time.Duration(rem)); err != nil {
			if HandbackMonoNow() >= end {
				return fmt.Errorf("report budget exhausted")
			}
			return err
		}
		remaining := time.Duration(end - HandbackMonoNow())
		if remaining <= 0 {
			return fmt.Errorf("report budget exhausted")
		}
		wait := remaining
		if wait > 250*time.Millisecond {
			wait = 250 * time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case ack := <-c.ackCh:
			timer.Stop()
			if ack.result == result {
				if ack.ok {
					return nil
				}
				return fmt.Errorf("report not recorded")
			}
		case <-timer.C:
			if HandbackMonoNow() >= end {
				return fmt.Errorf("report budget exhausted")
			}
		case <-c.done:
			timer.Stop()
			return fmt.Errorf("handback control closed")
		}
	}
}

// Admit requests the foreground handover admission. The supervisor decides it
// serially with the entry's exit event: an exit event already available
// closes the admission, so the proxy completes only the mode restore and
// final discard and never transfers the foreground. If the supervisor already
// notified this execution that the entry exited, the admission is denied
// without waiting.
func (c *HandbackControl) Admit(budget time.Duration) (granted bool, entryStatus int, err error) {
	if budget < 0 {
		budget = 0
	}
	if err := c.writeWithin(frameAdmit, handbackIDPayload(c.execID), budget); err != nil {
		return false, 0, err
	}
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case r := <-c.admitCh:
		return r.granted, r.entryStatus, nil
	case <-timer.C:
		return false, 0, fmt.Errorf("handover admission timed out")
	case <-c.done:
		return false, 0, fmt.Errorf("handback control closed")
	}
}

// Diagnostic writes the bounded diagnostic text into the reserved
// session-local stderr path. It is one-way: a missing or lost answer never
// changes the proxy's behaviour.
func (c *HandbackControl) Diagnostic(text string, budget time.Duration) error {
	if len(text) > handbackDiagLimit {
		text = text[:handbackDiagLimit]
	}
	payload := append(handbackIDPayload(c.execID), []byte(text)...)
	return c.writeWithin(frameDiagnostic, payload, budget)
}

// EntryExited returns whether the supervisor notified the entry's exit event
// and its numeric status.
func (c *HandbackControl) EntryExited() (bool, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.entryExited, c.entryStatus
}

// EntryExitTime returns the supervisor's t0 on the shared monotonic clock.
func (c *HandbackControl) EntryExitTime() (hasT0 bool, t0 int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hasT0, c.t0
}

// EntryExitSignal closes once the supervisor's t0 frame arrives so the proxy
// can stop passthrough and cancel its remote session without waiting for it.
func (c *HandbackControl) EntryExitSignal() <-chan struct{} { return c.t0Ch }

// Done closes when the control connection ends.
func (c *HandbackControl) Done() <-chan struct{} { return c.done }

func (c *HandbackControl) Close() error {
	return c.conn.Close()
}

// handbackRuntime wires the session's handback coordinator to its control
// server and to the tracer main loop.
type handbackRuntime struct {
	coord  *handbackCoordinator
	events chan handbackEvent
	server *handbackServer
}

func newHandbackRuntime(terminalFD int) *handbackRuntime {
	return &handbackRuntime{
		coord:  newHandbackCoordinator(HandbackMonoNow, terminalFD),
		events: make(chan handbackEvent, 256),
	}
}

func (h *handbackRuntime) start() error {
	s, err := newHandbackServerFor(HandbackFailureSock, h.events, h.coord)
	if err != nil {
		return err
	}
	h.server = s
	return nil
}

func (h *handbackRuntime) close() {
	if h.server != nil {
		_ = h.server.Close()
	}
}

// HandbackAdmitBudget bounds the proxy's wait for the admission reply: at
// most two seconds and never past t0+25s (the steps deadline).
func HandbackAdmitBudget(hasT0 bool, t0, now int64) int64 {
	budget := int64(2 * time.Second)
	if hasT0 {
		if hard := t0 + handbackStepsDeadlineNs - now; hard < budget {
			budget = hard
		}
	}
	if budget < 0 {
		budget = 0
	}
	return budget
}

// HandbackCredentialBudget bounds the best-effort done notification after a
// credential write; the decision never depends on it, and it must not push
// the exit past t0+25s.
func HandbackCredentialBudget(hasT0 bool, t0, now int64) int64 {
	budget := int64(100 * time.Millisecond)
	if hasT0 {
		if hard := t0 + handbackStepsDeadlineNs - now; hard < budget {
			budget = hard
		}
	}
	if budget < 0 {
		budget = 0
	}
	return budget
}

// failureLatched reports whether a real handback failure is latched for the
// session, and which proxy execution produced it (-1 when unknown).
func (c *handbackCoordinator) failureLatched() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.failure
}

func (c *handbackCoordinator) failureProxyPID() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failureExec == nil {
		return -1
	}
	return c.failureExec.pid
}

func (c *handbackCoordinator) timeoutRegistered() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.timeout
}

// HandbackStepsExpired reports whether the t0+25s deadline for the terminal
// steps and result decision has been reached; no later step or credential
// write may start once it holds (M-3:75).
func HandbackStepsExpired(hasT0 bool, t0, now int64) bool {
	return hasT0 && now >= t0+handbackStepsDeadlineNs
}
