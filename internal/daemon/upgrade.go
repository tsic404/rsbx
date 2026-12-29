package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	envHandoff    = "RSBX_RSBXD_HANDOFF"
	envAttempt    = "RSBX_RSBXD_ATTEMPT"
	envGeneration = "RSBX_RSBXD_GENERATION"
	envHandoffFD  = "RSBX_RSBXD_HANDOFF_FD"
	envLockFD     = "RSBX_RSBXD_LOCK_FD"
	envOldExitFD  = "RSBX_RSBXD_OLD_EXIT_FD"
)

// HandoffSpec is the inherited entry a candidate receives from the running
// generation: the listening socket, the shared exclusive lock and a pipe that
// reaches EOF when the previous generation exits.
type HandoffSpec struct {
	AttemptID  string
	Generation string
	HandoffFD  int
	LockFD     int
	OldExitFD  int
}

// HandoffFromEnv reports whether this process was started as a handover
// candidate by a running rsbxd.
func HandoffFromEnv() (*HandoffSpec, bool, error) {
	if os.Getenv(envHandoff) != "1" {
		return nil, false, nil
	}
	parse := func(name string) (int, error) {
		raw := os.Getenv(name)
		if raw == "" {
			return 0, fmt.Errorf("%s is required for a handover candidate", name)
		}
		return strconv.Atoi(raw)
	}
	handoffFD, err := parse(envHandoffFD)
	if err != nil {
		return nil, true, err
	}
	lockFD, err := parse(envLockFD)
	if err != nil {
		return nil, true, err
	}
	oldExitFD, err := parse(envOldExitFD)
	if err != nil {
		return nil, true, err
	}
	attempt := os.Getenv(envAttempt)
	gen := os.Getenv(envGeneration)
	if attempt == "" || gen == "" {
		return nil, true, errors.New("handover candidate requires an attempt and generation id")
	}
	return &HandoffSpec{AttemptID: attempt, Generation: gen, HandoffFD: handoffFD, LockFD: lockFD, OldExitFD: oldExitFD}, true, nil
}

// UnixOptions configures the Unix-socket daemon lifecycle.
type UnixOptions struct {
	Socket    string
	Control   string
	Version   string
	TCPListen bool
	// LockFile is the open file already holding the instance lock for an
	// ordinary start. When nil, RunUnix takes the lock itself.
	LockFile *os.File
	Logf     func(format string, args ...any)
	Now      func() time.Time
	Deadline time.Duration
	Handoff  *HandoffSpec

	// Hooks used by in-process tests to place a failure at a lifecycle boundary.
	beforeStopAccept       func()
	afterStopAccept        func()
	beforeTransfer         func(proc *os.Process, exited <-chan struct{})
	beforeReceiverActivate func()
	beforeCandidateReady   func()
	onAcceptWait           func(gen string, waiting bool)
	onAccept               func(gen string)
	onTransferred          func(id string)
}

type connTracker struct {
	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	changed chan struct{}
}

func newConnTracker() *connTracker {
	return &connTracker{conns: map[net.Conn]struct{}{}, changed: make(chan struct{})}
}

func (t *connTracker) add(c net.Conn) {
	t.mu.Lock()
	t.conns[c] = struct{}{}
	t.notifyLocked()
	t.mu.Unlock()
}

func (t *connTracker) remove(c net.Conn) {
	t.mu.Lock()
	delete(t.conns, c)
	t.notifyLocked()
	t.mu.Unlock()
}

func (t *connTracker) notifyLocked() {
	close(t.changed)
	t.changed = make(chan struct{})
}

func (t *connTracker) watch() <-chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.changed
}

func (t *connTracker) count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.conns)
}

func (t *connTracker) closeAll() {
	t.mu.Lock()
	conns := make([]net.Conn, 0, len(t.conns))
	for c := range t.conns {
		conns = append(conns, c)
	}
	t.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

type lifecycle struct {
	opts     UnixOptions
	store    *recordStore
	srv      *Server
	genMu    sync.RWMutex
	gen      string
	version  string
	socket   string
	control  string
	tcp      bool
	now      func() time.Time
	deadline time.Duration

	lockFileMu sync.Mutex
	lockFile   *os.File
	ln         *entryListener
	tracker    *connTracker

	acceptMu       sync.Mutex
	accepting      bool
	acceptStopping bool
	acceptDone     chan struct{}

	candMu       sync.Mutex
	cand         *exec.Cmd
	oldExitWrite *os.File

	ctlMu sync.Mutex
	ctl   *controlServer

	oldExitedCh chan struct{}
	exitOnce    sync.Once
	upgradeWG   sync.WaitGroup

	forced             atomic.Bool
	spawnCandidateHook func(a UpgradeAttempt) (*exec.Cmd, <-chan struct{}, error)
}

func (l *lifecycle) logf(format string, args ...any) {
	if l.opts.Logf != nil {
		l.opts.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

func (l *lifecycle) setGen(gen string) {
	l.genMu.Lock()
	l.gen = gen
	l.genMu.Unlock()
}

func (l *lifecycle) genID() string {
	l.genMu.RLock()
	defer l.genMu.RUnlock()
	return l.gen
}

func (l *lifecycle) notifyAcceptWait(waiting bool) {
	if l.opts.onAcceptWait != nil {
		l.opts.onAcceptWait(l.genID(), waiting)
	}
}

func (l *lifecycle) notifyAccept() {
	if l.opts.onAccept != nil {
		l.opts.onAccept(l.genID())
	}
}

func (l *lifecycle) notifyAfterStopAccept() {
	if l.opts.afterStopAccept != nil {
		l.opts.afterStopAccept()
	}
}

func (l *lifecycle) notifyTransferred(id string) {
	if l.opts.onTransferred != nil {
		l.opts.onTransferred(id)
	}
}

// RunUnix runs a daemon generation on one Unix socket with the M-4 lifecycle:
// an ordinary generation binds the entry, a candidate inherits it. It returns
// only when this generation has drained or its candidate was revoked.
func RunUnix(opts UnixOptions) error {
	l := newLifecycle(opts)
	if opts.Handoff != nil {
		return l.runCandidate()
	}
	return l.runOrdinary()
}

func newLifecycle(opts UnixOptions) *lifecycle {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Deadline <= 0 {
		opts.Deadline = UpgradeDeadline
	}
	if opts.Control == "" && opts.Socket != "" {
		opts.Control = defaultControlPath(opts.Socket)
	}
	return &lifecycle{
		opts:        opts,
		store:       newRecordStore(opts.Socket, opts.Now),
		srv:         &Server{Logf: opts.Logf},
		version:     opts.Version,
		socket:      opts.Socket,
		control:     opts.Control,
		tcp:         opts.TCPListen,
		now:         opts.Now,
		deadline:    opts.Deadline,
		tracker:     newConnTracker(),
		oldExitedCh: make(chan struct{}),
	}
}

func (l *lifecycle) runOrdinary() error {
	if l.socket == "" {
		return errors.New("rsbxd: -socket is required for a Unix socket daemon")
	}
	lock := l.opts.LockFile
	if lock == nil {
		var err error
		lock, err = LockInstance(l.socket + ".lock")
		if err != nil {
			return err
		}
	}
	l.lockFile = lock
	defer lock.Close()

	gen, err := l.store.allocGeneration()
	if err != nil {
		return err
	}
	l.setGen(gen)

	if dir := filepath.Dir(l.socket); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	// The exclusive lock above makes this unlink safe: no other daemon serves
	// the path. A handover candidate never reaches this branch.
	os.Remove(l.socket)
	ln, err := listenUnixEntry(l.socket)
	if err != nil {
		return err
	}
	l.ln = ln
	l.logf("rsbxd: socket=%s", l.socket)

	if l.control != "" {
		if err := l.bindControl(); err != nil {
			ln.Close()
			return err
		}
	}
	l.startAccept()

	<-l.oldExitedCh
	l.stopAccept()
	l.upgradeWG.Wait()
	l.shutdownControl()
	l.closeListener()
	l.candMu.Lock()
	if l.oldExitWrite != nil {
		l.oldExitWrite.Close()
		l.oldExitWrite = nil
	}
	l.candMu.Unlock()
	return nil
}

func (l *lifecycle) runCandidate() error {
	h := l.opts.Handoff
	if l.opts.TCPListen || l.opts.Handoff == nil {
		return errors.New("handover candidate cannot enable TCP listen")
	}
	listenerFD, err := recvHandoffFD(h.HandoffFD)
	if err != nil {
		return fmt.Errorf("handoff candidate: receive listener: %w", err)
	}
	ul, err := inheritedUnixEntry(listenerFD, l.socket)
	if err != nil {
		unix.Close(listenerFD)
		return fmt.Errorf("handoff candidate: inherited listener: %w", err)
	}
	l.ln = ul

	lockFile := os.NewFile(uintptr(h.LockFD), "inherited-lock")
	if lockFile == nil {
		ul.Close()
		return errors.New("handoff candidate: missing inherited lock")
	}
	l.lockFile = lockFile

	oldExitReader := os.NewFile(uintptr(h.OldExitFD), "old-exit")
	if oldExitReader == nil {
		ul.Close()
		return errors.New("handoff candidate: missing old-exit pipe")
	}
	oldExited := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, oldExitReader)
		oldExitReader.Close()
		close(oldExited)
	}()

	l.setGen(h.Generation)
	if l.opts.beforeCandidateReady != nil {
		l.opts.beforeCandidateReady()
	}
	if err := l.candidateReady(h); err != nil {
		l.closeListener()
		return err
	}

	// Wait for the access record to point at this generation. Readiness alone
	// does not grant the receiving right.
	poll := time.NewTicker(3 * time.Millisecond)
	defer poll.Stop()
	for {
		a, err := l.store.readAttempt(h.AttemptID)
		if err != nil {
			l.closeListener()
			return fmt.Errorf("handoff candidate: read attempt: %w", err)
		}
		if a == nil || a.CandidateGeneration != h.Generation {
			l.closeListener()
			return errors.New("handoff candidate: attempt does not name this generation")
		}
		if a.TransferPoint != 0 {
			if a.ReceiverGeneration != h.Generation {
				l.closeListener()
				return errors.New("handoff candidate: receiving right went to another generation")
			}
			break
		}
		if a.Phase == PhaseRevoked || a.Phase == PhaseCompleted || a.Phase == PhaseFailed {
			l.closeListener()
			return fmt.Errorf("handoff candidate: attempt closed before transfer (%s)", a.Phase)
		}
		select {
		case <-oldExited:
			// The previous generation died; only a recorded transfer still
			// grants this generation the receiving right.
			a2, err := l.store.readAttempt(h.AttemptID)
			if err != nil || a2 == nil || a2.TransferPoint == 0 || a2.ReceiverGeneration != h.Generation {
				l.closeListener()
				return errors.New("handoff candidate: previous generation exited before transfer")
			}
			goto activate
		case <-poll.C:
		}
	}

activate:
	if l.opts.beforeReceiverActivate != nil {
		l.opts.beforeReceiverActivate()
	}
	l.startAccept()
	if err := l.store.markReceiverAccepting(h.AttemptID, h.Generation, l.now()); err != nil {
		l.logf("rsbxd: generation %s could not record receiving activation: %v", l.genID(), err)
	}

	// The draining generation keeps the management entry until it exits, so
	// queries, waits and force drain stay available during the drain. This
	// generation takes the entry over once the previous owner is gone.
	go func() {
		select {
		case <-oldExited:
			l.bindControlWithRetry()
		case <-l.oldExitedCh:
		}
	}()

	<-l.oldExitedCh
	l.upgradeWG.Wait()
	l.shutdownControl()
	l.closeListener()
	return nil
}

func (l *lifecycle) candidateReady(h *HandoffSpec) error {
	a, err := l.store.readAttempt(h.AttemptID)
	if err != nil {
		return fmt.Errorf("handoff candidate: %w", err)
	}
	if a == nil || a.CandidateGeneration != h.Generation {
		return errors.New("handoff candidate: attempt does not name this generation")
	}
	if a.HandoverProtocol != HandoverProtocol {
		_ = l.store.revokeAttempt(h.AttemptID, "candidate", fmt.Sprintf("handover protocol %d is incompatible with %d", HandoverProtocol, a.HandoverProtocol), l.now())
		return fmt.Errorf("handoff candidate: incompatible handover protocol %d", a.HandoverProtocol)
	}
	pid := os.Getpid()
	start, err := processStartTime(pid)
	if err != nil {
		return fmt.Errorf("handoff candidate: identify process: %w", err)
	}
	if err := l.store.markCandidateReady(h.AttemptID, h.Generation, l.version, HandoverProtocol, pid, start, l.now()); err != nil {
		_ = l.store.revokeAttempt(h.AttemptID, "candidate", err.Error(), l.now())
		return fmt.Errorf("handoff candidate: %w", err)
	}
	return nil
}

func (l *lifecycle) startAccept() {
	l.acceptMu.Lock()
	defer l.acceptMu.Unlock()
	if l.accepting || l.ln == nil {
		return
	}
	done := make(chan struct{})
	l.accepting = true
	l.acceptStopping = false
	l.acceptDone = done
	go l.acceptLoop(done)
}

func (l *lifecycle) acceptLoop(done chan struct{}) {
	defer close(done)
	for {
		l.notifyAcceptWait(true)
		c, err := l.ln.Accept()
		l.notifyAcceptWait(false)
		if err != nil {
			l.acceptMu.Lock()
			stopping := l.acceptStopping
			l.acceptMu.Unlock()
			if stopping || errors.Is(err, errEntryPaused) || errors.Is(err, net.ErrClosed) {
				return
			}
			l.logf("rsbxd: accept: %v", err)
			continue
		}
		// Register before handing the connection to a goroutine so the stop
		// barrier sees every connection this generation accepted.
		l.tracker.add(c)
		l.syncUnsettled()
		l.notifyAccept()
		go func(c net.Conn) {
			defer func() {
				l.tracker.remove(c)
				l.syncUnsettled()
			}()
			l.srv.ServeConn(c)
		}(c)
		l.acceptMu.Lock()
		stopping := l.acceptStopping
		l.acceptMu.Unlock()
		if stopping {
			return
		}
	}
}

// stopAccept ends accepting without closing the socket, so a pre-switch
// revocation can resume it. It returns only after every accept already
// initiated has settled and its connection is registered.
func (l *lifecycle) stopAccept() {
	l.acceptMu.Lock()
	if !l.accepting {
		l.acceptMu.Unlock()
		return
	}
	l.acceptStopping = true
	done := l.acceptDone
	l.acceptMu.Unlock()
	l.ln.interrupt()
	<-done
	l.acceptMu.Lock()
	l.accepting = false
	l.acceptDone = nil
	l.acceptMu.Unlock()
}

func (l *lifecycle) resumeAccept() {
	if l.ln == nil {
		return
	}
	l.ln.resume()
	l.startAccept()
}

func (l *lifecycle) closeListener() {
	if l.ln == nil {
		return
	}
	_ = l.ln.Close()
}

func (l *lifecycle) syncUnsettled() {
	a, err := l.store.readAttempt("")
	if err != nil || a == nil || a.SourceGeneration != l.genID() || a.OldExited {
		return
	}
	if a.OldUnsettled == l.tracker.count() {
		return
	}
	_ = l.store.setUnsettledForSource(l.genID(), l.tracker.count(), l.now())
}

func (l *lifecycle) bindControl() error {
	srv := newControlServer(l.control, uint32(os.Getuid()), l.handleControl, l.logf)
	if err := srv.listen(); err != nil {
		return err
	}
	srv.start()
	l.ctlMu.Lock()
	l.ctl = srv
	l.ctlMu.Unlock()
	return nil
}

func (l *lifecycle) bindControlWithRetry() {
	deadlineAt := time.Now().Add(5 * time.Second)
	for {
		err := l.bindControl()
		if err == nil {
			return
		}
		if time.Now().After(deadlineAt) {
			l.logf("rsbxd: generation %s could not take over the control socket: %v", l.genID(), err)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (l *lifecycle) shutdownControl() {
	l.ctlMu.Lock()
	srv := l.ctl
	l.ctl = nil
	l.ctlMu.Unlock()
	if srv != nil {
		srv.shutdown()
	}
}

func (l *lifecycle) retire() {
	l.exitOnce.Do(func() { close(l.oldExitedCh) })
}

func (l *lifecycle) handleControl(req ControlRequest) ControlResponse {
	switch req.Op {
	case "upgrade":
		a, err := l.startUpgrade(req.Candidate)
		if err != nil {
			return ControlResponse{OK: false, Error: err.Error()}
		}
		return ControlResponse{OK: true, Status: "upgrade_started", Attempt: &a}
	case "query":
		a, err := l.readAttemptView(req.Attempt)
		if err != nil {
			return ControlResponse{OK: false, Error: err.Error()}
		}
		return ControlResponse{OK: true, Status: a.Phase, Attempt: a}
	case "wait":
		return l.waitDrain(req)
	case "force":
		return l.forceDrain(req)
	default:
		return ControlResponse{OK: false, Error: fmt.Sprintf("unknown control operation %q", req.Op)}
	}
}

func (l *lifecycle) readAttemptView(id string) (*UpgradeAttempt, error) {
	a, err := l.store.readAttemptReconciled(id)
	if err != nil {
		return nil, err
	}
	if a.SourceGeneration == l.genID() && !a.OldExited {
		a.OldUnsettled = l.tracker.count()
	}
	return a, nil
}

func (l *lifecycle) startUpgrade(candidatePath string) (UpgradeAttempt, error) {
	if l.tcp {
		return UpgradeAttempt{}, errors.New("online upgrade is not supported with TCP listen")
	}
	started := l.now()
	if err := validateCandidatePath(candidatePath); err != nil {
		return UpgradeAttempt{}, err
	}
	version, err := probeCandidate(candidatePath)
	if err != nil {
		return UpgradeAttempt{}, err
	}
	deadline := started.Add(l.deadline)
	a, err := l.store.startAttempt(l.genID(), l.version, version, candidatePath, started)
	if err != nil {
		return a, err
	}
	l.upgradeWG.Add(1)
	go func() {
		defer l.upgradeWG.Done()
		l.prepareUpgrade(a, deadline)
	}()
	return a, nil
}

func validateCandidatePath(path string) error {
	if path == "" {
		return errors.New("candidate executable path is required")
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("candidate path %q must be an absolute local path", path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("candidate path %q: %w", path, err)
	}
	if info.IsDir() {
		return fmt.Errorf("candidate path %q is a directory", path)
	}
	if info.Mode()&0o111 == 0 {
		return fmt.Errorf("candidate path %q is not executable", path)
	}
	return nil
}

type candidateProbe struct {
	Protocol int    `json:"protocol"`
	Version  string `json:"version"`
}

// probeCandidate asks the candidate whether it speaks this handover protocol
// before an attempt is accepted. An artifact that does not answer supportably
// is refused outright instead of being launched against the live entry.
func probeCandidate(path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-handover-probe")
	var out bytes.Buffer
	cmd.Stdout = &out
	err := defaultChildReaper.start(cmd)
	if err != nil {
		return "", fmt.Errorf("candidate %q is not a compatible rsbxd artifact: %v", path, err)
	}
	err = defaultChildReaper.wait(cmd)
	if err != nil {
		return "", fmt.Errorf("candidate %q is not a compatible rsbxd artifact: %v", path, err)
	}
	var probe candidateProbe
	if err := json.Unmarshal(out.Bytes(), &probe); err != nil {
		return "", fmt.Errorf("candidate %q is not a compatible rsbxd artifact: %v", path, err)
	}
	if probe.Protocol != HandoverProtocol {
		return "", fmt.Errorf("candidate %q reports handover protocol %d, need %d", path, probe.Protocol, HandoverProtocol)
	}
	return probe.Version, nil
}

func (l *lifecycle) prepareUpgrade(a UpgradeAttempt, deadline time.Time) {
	select {
	case <-l.oldExitedCh:
		return
	default:
	}
	cmd, exited, err := l.launchCandidate(a)
	if err != nil {
		_ = l.store.revokeAttempt(a.ID, "start", "start candidate: "+err.Error(), l.now())
		return
	}
	remaining := deadline.Sub(l.now())
	if remaining <= 0 {
		l.revokeAndReclaim(a.ID, "deadline", "no transfer before the upgrade deadline", cmd, exited)
		return
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	poll := time.NewTicker(2 * time.Millisecond)
	defer poll.Stop()
	for {
		cur, err := l.store.readAttempt(a.ID)
		if err == nil && cur != nil {
			switch cur.Phase {
			case PhaseRevoked, PhaseCompleted, PhaseFailed:
				l.reclaimCandidate(cmd, exited)
				return
			}
			if cur.CandidateReady {
				l.advanceToTransfer(a.ID, deadline, cmd, exited)
				return
			}
		}
		select {
		case <-exited:
			_ = l.store.revokeAttempt(a.ID, "start", "candidate exited before becoming ready", l.now())
			return
		case <-l.oldExitedCh:
			l.reclaimCandidate(cmd, exited)
			return
		case <-timer.C:
			l.revokeAndReclaim(a.ID, "deadline", "candidate did not become ready before the upgrade deadline", cmd, exited)
			return
		case <-poll.C:
		}
	}
}

func (l *lifecycle) advanceToTransfer(id string, deadline time.Time, cmd *exec.Cmd, exited <-chan struct{}) {
	select {
	case <-l.oldExitedCh:
		l.reclaimCandidate(cmd, exited)
		return
	default:
	}
	if l.opts.beforeStopAccept != nil {
		l.opts.beforeStopAccept()
	}
	l.stopAccept()
	l.notifyAfterStopAccept()
	select {
	case <-l.oldExitedCh:
		l.reclaimCandidate(cmd, exited)
		return
	default:
	}
	if err := l.store.markAcceptStopped(id, l.tracker.count(), l.now()); err != nil {
		// The attempt was revoked or closed concurrently; resume accepting.
		l.resumeAcceptAfterRevoke(cmd, exited)
		return
	}
	if l.opts.beforeTransfer != nil {
		var proc *os.Process
		if cmd != nil {
			proc = cmd.Process
		}
		l.opts.beforeTransfer(proc, exited)
	}
	select {
	case <-exited:
		l.revokeAndReclaim(id, "candidate", "candidate exited after accept stopped and before transfer", cmd, exited)
		l.resumeAcceptAfterRevoke(cmd, exited)
		return
	default:
	}
	if cur, err := l.store.readAttempt(id); err == nil && cur != nil {
		if cur.Phase == PhaseRevoked || cur.Phase == PhaseCompleted || cur.Phase == PhaseFailed {
			l.resumeAcceptAfterRevoke(cmd, exited)
			return
		}
	}
	if err := l.store.tryTransfer(id, deadline); err != nil {
		if !errors.Is(err, errDeadlineReached) && !errors.Is(err, errAlreadyTransferred) && !errors.Is(err, errAttemptClosed) {
			_ = l.store.revokeAttempt(id, "transfer", err.Error(), l.now())
		}
		l.resumeAcceptAfterRevoke(cmd, exited)
		return
	}
	l.notifyTransferred(id)

	// The access record now names the candidate. Closing the old descriptor
	// stops accepting for good without removing or closing the shared socket.
	l.closeListener()
	go l.afterTransfer(id, cmd, exited)
}

func (l *lifecycle) launchCandidate(a UpgradeAttempt) (*exec.Cmd, <-chan struct{}, error) {
	if l.spawnCandidateHook != nil {
		return l.spawnCandidateHook(a)
	}
	return l.spawnCandidate(a)
}

func (l *lifecycle) revokeAndReclaim(id, stage, reason string, cmd *exec.Cmd, exited <-chan struct{}) {
	_ = l.store.revokeAttempt(id, stage, reason, l.now())
	l.reclaimCandidate(cmd, exited)
}

func (l *lifecycle) reclaimCandidate(cmd *exec.Cmd, exited <-chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	select {
	case <-exited:
	default:
		_ = cmd.Process.Kill()
		select {
		case <-exited:
		case <-time.After(2 * time.Second):
		}
	}
	l.candMu.Lock()
	if l.cand == cmd && l.oldExitWrite != nil {
		l.oldExitWrite.Close()
		l.oldExitWrite = nil
	}
	l.candMu.Unlock()
}

// resumeAcceptAfterRevoke reclaims the candidate first so its copy of the
// listening socket is gone, then resumes accepting on the old entry.
func (l *lifecycle) resumeAcceptAfterRevoke(cmd *exec.Cmd, exited <-chan struct{}) {
	l.reclaimCandidate(cmd, exited)
	l.resumeAccept()
}

func (l *lifecycle) spawnCandidate(a UpgradeAttempt) (*exec.Cmd, <-chan struct{}, error) {
	if l.ln == nil {
		return nil, nil, errors.New("entry listener is not open")
	}
	l.lockFileMu.Lock()
	lockFile := l.lockFile
	l.lockFileMu.Unlock()
	if lockFile == nil {
		return nil, nil, errors.New("entry lock is not held")
	}
	exR, exW, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	defer exR.Close()

	handoff, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		exW.Close()
		return nil, nil, err
	}
	parentEnd := handoff[0]
	childFile := os.NewFile(uintptr(handoff[1]), "handoff")

	cmd := exec.Command(a.CandidatePath, "-socket", l.socket, "-control", l.control)
	cmd.Env = append(os.Environ(),
		envHandoff+"=1",
		envAttempt+"="+a.ID,
		envGeneration+"="+a.CandidateGeneration,
		envLockFD+"=3",
		envOldExitFD+"=4",
		envHandoffFD+"=5",
	)
	cmd.ExtraFiles = []*os.File{lockFile, exR, childFile}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	l.lockFileMu.Lock()
	err = defaultChildReaper.start(cmd)
	l.lockFileMu.Unlock()
	if err != nil {
		childFile.Close()
		unix.Close(parentEnd)
		exW.Close()
		return nil, nil, err
	}
	childFile.Close()
	if err := sendHandoffFD(parentEnd, l.ln.rawFD()); err != nil {
		unix.Close(parentEnd)
		_ = cmd.Process.Kill()
		_ = defaultChildReaper.wait(cmd)
		exW.Close()
		return nil, nil, fmt.Errorf("send listener to candidate: %w", err)
	}
	unix.Close(parentEnd)

	l.candMu.Lock()
	l.cand = cmd
	l.oldExitWrite = exW
	l.candMu.Unlock()
	exited := make(chan struct{})
	go func() {
		_ = defaultChildReaper.wait(cmd)
		close(exited)
	}()
	return cmd, exited, nil
}

func sendHandoffFD(sock, listenerFD int) error {
	payload := []byte{1}
	if _, err := unix.SendmsgN(sock, payload, unix.UnixRights(listenerFD), nil, 0); err != nil {
		return err
	}
	return nil
}

func recvHandoffFD(sock int) (int, error) {
	buf := make([]byte, 1)
	oob := make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := unix.Recvmsg(sock, buf, oob, unix.MSG_CMSG_CLOEXEC)
	_ = unix.Close(sock)
	if err != nil {
		return -1, err
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return -1, err
	}
	for _, m := range msgs {
		fds, err := unix.ParseUnixRights(&m)
		if err != nil {
			continue
		}
		if len(fds) > 0 {
			for _, extra := range fds[1:] {
				_ = unix.Close(extra)
			}
			return fds[0], nil
		}
	}
	return -1, errors.New("candidate did not receive a listener descriptor")
}

func (l *lifecycle) afterTransfer(id string, cmd *exec.Cmd, exited <-chan struct{}) {
	var exitCh <-chan struct{} = exited
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case <-exitCh:
			if x, _ := l.store.markReceiverFailed(id, "receiving generation exited", l.now()); x != nil {
				// The receiving generation lost the entry. This generation is
				// only draining and must let a restored sole receiver bind, so
				// it releases its share of the instance lock without reclaiming
				// the listening right.
				l.releaseLock()
			}
			exitCh = nil
		default:
		}
		if a, err := l.store.readAttempt(id); err == nil && a != nil && a.Forced && !l.forced.Swap(true) {
			// Authorized force drain for this generation: M-3 terminates this
			// generation's connections; the loop then waits for cleanup.
			l.tracker.closeAll()
		}
		if n := l.tracker.count(); n == 0 {
			l.finishDrain(id)
			return
		}
		select {
		case <-l.tracker.watch():
		case <-exitCh:
		case <-poll.C:
		}
	}
}

func (l *lifecycle) releaseLock() {
	l.lockFileMu.Lock()
	defer l.lockFileMu.Unlock()
	if l.lockFile != nil {
		_ = l.lockFile.Close()
		l.lockFile = nil
	}
}
func (l *lifecycle) finishDrain(id string) {
	if _, _, err := l.store.completeAttempt(id, EndNatural, l.now()); err != nil {
		l.logf("rsbxd: generation %s could not record drain completion: %v", l.genID(), err)
	}
	l.retire()
}

func (l *lifecycle) waitDrain(req ControlRequest) ControlResponse {
	if req.TimeoutSeconds != nil && *req.TimeoutSeconds <= 0 {
		return ControlResponse{OK: false, Error: "timeout_seconds must be a positive integer"}
	}
	a, err := l.readAttemptView(req.Attempt)
	if err != nil {
		return ControlResponse{OK: false, Error: err.Error()}
	}
	if a.Phase == PhaseRevoked {
		return ControlResponse{OK: true, Status: "revoked", Attempt: a}
	}
	if a.TransferPoint == 0 {
		return ControlResponse{OK: false, Error: "attempt has not transferred yet"}
	}
	if a.OldExited {
		return ControlResponse{OK: true, Status: "drained", Attempt: a}
	}
	var timer <-chan time.Time
	if req.TimeoutSeconds != nil {
		t := time.NewTimer(time.Duration(*req.TimeoutSeconds) * time.Second)
		defer t.Stop()
		timer = t.C
	}
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case <-timer:
			a, err := l.readAttemptView(req.Attempt)
			if err != nil {
				return ControlResponse{OK: false, Error: err.Error()}
			}
			if a.OldExited {
				return drainedStatus(a)
			}
			return ControlResponse{OK: true, Status: "drain_timeout", Attempt: a}
		case <-poll.C:
			a, err := l.readAttemptView(req.Attempt)
			if err != nil {
				return ControlResponse{OK: false, Error: err.Error()}
			}
			if a.OldExited {
				return drainedStatus(a)
			}
		}
	}
}

func drainedStatus(a *UpgradeAttempt) ControlResponse {
	status := "drained"
	if a.Phase == PhaseFailed {
		status = "failed"
	}
	return ControlResponse{OK: true, Status: status, Attempt: a}
}

func (l *lifecycle) forceDrain(req ControlRequest) ControlResponse {
	if req.Generation == "" {
		return ControlResponse{OK: false, Error: "generation is required"}
	}
	a, err := l.store.beginForce(req.Attempt, req.Generation, l.now())
	if err != nil {
		return ControlResponse{OK: false, Error: err.Error()}
	}
	// The draining old generation terminates its own connections under M-3
	// (it watches the same record); the caller waits for its exit.
	if l.genID() == a.SourceGeneration {
		l.tracker.closeAll()
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		cur, err := l.readAttemptView(a.ID)
		if err != nil {
			return ControlResponse{OK: false, Error: err.Error()}
		}
		if cur.OldExited {
			return ControlResponse{OK: true, Status: "forced", Attempt: cur}
		}
		if time.Now().After(deadline) {
			return ControlResponse{OK: false, Error: "old generation did not exit after force drain"}
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// LoadAttempt reads an upgrade attempt record directly from the lifecycle
// store. It serves result queries when the process that owned the management
// entry is gone, such as after an abnormal receiver exit.
func LoadAttempt(socket, attempt string) (*UpgradeAttempt, error) {
	return newRecordStore(socket, nil).readAttemptReconciled(attempt)
}

// LockInstance takes the exclusive advisory lock for one entry for the lifetime
// of the returned file. The lock belongs to the open file description, so a
// candidate that inherits the same descriptor keeps the reservation after the
// old process closes it.
func LockInstance(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another rsbxd already serves this socket (%s)", path)
	}
	return f, nil
}

// StartTCPControl exposes the management entry for a TCP-listening daemon so
// an attempted online upgrade is explicitly refused instead of silently
// unsupported. It returns a stop function.
func StartTCPControl(path, version string, logf func(string, ...any)) (func(), error) {
	if path == "" {
		return func() {}, nil
	}
	if logf == nil {
		logf = log.Printf
	}
	l := newLifecycle(UnixOptions{Version: version, TCPListen: true, Control: path, Logf: logf})
	if err := l.bindControl(); err != nil {
		return nil, err
	}
	return func() { l.shutdownControl() }, nil
}
