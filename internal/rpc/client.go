// Package rpc is the client side of the daemon connection: one multiplexed
// control connection for filesystem requests, plus one connection per exec
// session (so a long running process never head-of-line blocks stat calls).
package rpc

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"rsbx/internal/proto"
)

// Target describes how to reach the daemon.
type Target struct {
	// Socket is a unix socket path, used when Command is empty.
	Socket string
	// Command, when set, starts a stdio daemon (e.g. an ssh invocation).
	Command   []string
	Address   string
	TLSConfig *tls.Config
}

// DialContext connects to the daemon. For a command transport, ctx owns the
// subprocess for the lifetime of the connection, not just while it starts.
func (t Target) DialContext(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if t.Address != "" {
		if t.TLSConfig == nil {
			return nil, fmt.Errorf("network transport requires authenticated TLS")
		}
		dialer := tls.Dialer{Config: t.TLSConfig, NetDialer: &net.Dialer{Timeout: 15 * time.Second}}
		return dialer.DialContext(ctx, "tcp", t.Address)
	}
	if len(t.Command) == 0 {
		var d net.Dialer
		return d.DialContext(ctx, "unix", t.Socket)
	}
	cmd := exec.CommandContext(ctx, t.Command[0], t.Command[1:]...)
	childIn, stdin, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	stdout, childOut, err := os.Pipe()
	if err != nil {
		childIn.Close()
		stdin.Close()
		return nil, err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = childIn, childOut, os.Stderr
	s := &stdioConn{r: stdout, w: stdin, cmd: cmd, done: make(chan struct{})}
	cmd.Cancel = s.stop
	if err := cmd.Start(); err != nil {
		childIn.Close()
		stdin.Close()
		stdout.Close()
		childOut.Close()
		return nil, err
	}
	childIn.Close()
	childOut.Close()
	// Own the pipes instead of using Cmd.StdoutPipe: Wait must not close
	// stdout before a normal EOF has drained the daemon's final response.
	go func() {
		cmd.Wait()
		close(s.done)
	}()
	if err := ctx.Err(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// stdioConn exposes a pair of pipes as a net.Conn.
type stdioConn struct {
	r       io.ReadCloser
	w       io.WriteCloser
	cmd     *exec.Cmd
	done    chan struct{}
	once    sync.Once
	stopErr error
}

func (s *stdioConn) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *stdioConn) Write(p []byte) (int, error) { return s.w.Write(p) }

// stop is also Cmd.Cancel, so cancellation unblocks both pipes before reaping
// the transport process. It deliberately does not wait: Cmd.Wait calls Cancel.
func (s *stdioConn) stop() error {
	s.once.Do(func() {
		s.w.Close()
		s.r.Close()
		s.stopErr = s.cmd.Process.Kill()
	})
	return s.stopErr
}

func (s *stdioConn) Close() error {
	err := s.stop()
	<-s.done
	if errors.Is(err, os.ErrProcessDone) {
		return nil
	}
	return err
}

// CloseWrite sends EOF without discarding the daemon's remaining output.
func (s *stdioConn) CloseWrite() error    { return s.w.Close() }
func (s *stdioConn) CloseRead() error     { return s.r.Close() }
func (s *stdioConn) LocalAddr() net.Addr  { return nil }
func (s *stdioConn) RemoteAddr() net.Addr { return nil }

func (s *stdioConn) SetDeadline(t time.Time) error {
	return errors.Join(s.SetReadDeadline(t), s.SetWriteDeadline(t))
}

func (s *stdioConn) SetReadDeadline(t time.Time) error {
	if r, ok := s.r.(interface{ SetReadDeadline(time.Time) error }); ok {
		return r.SetReadDeadline(t)
	}
	return errors.ErrUnsupported
}

func (s *stdioConn) SetWriteDeadline(t time.Time) error {
	if w, ok := s.w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return w.SetWriteDeadline(t)
	}
	return errors.ErrUnsupported
}

// FS is a multiplexed filesystem client whose lifetime ends permanently at Close.
type FS struct {
	dial      func(context.Context) (net.Conn, error)
	ctx       context.Context
	cancel    context.CancelFunc
	connectMu sync.Mutex // serializes lazy dialing without blocking Close
	mu        sync.Mutex
	conn      net.Conn
	gen       uint64 // connection generation; bumped whenever conn changes
	connected bool   // a connection has been established at least once
	closed    bool
	wmu       sync.Mutex
	next      uint32
	pending   map[uint32]chan fxResult
	// onForget runs with the names the daemon says are no longer answerable.
	onForget []func([]string)
	// onLost runs when the current connection dies. The filesystem view uses it
	// to stop answering from retained results the moment the daemon is gone,
	// instead of serving them until the next request happens to fail.
	onLost []func()
	// session names the session this client belongs to. Every connection sends
	// it before its first request, so the daemon can announce that session's
	// command starts to the views that answer for it.
	session string
	// watchTargets are the paths the daemon should watch for this session's
	// remote content cache. They are sent right after the session frame on
	// every connection, so a reconnect re-establishes the watcher.
	watchTargets []string
	// onWatch receives names whose remote state changed; onWatchFailure runs
	// when the daemon can no longer observe them.
	onWatch        []func([]string)
	onWatchFailure []func()
	// epoch is the newest mutation epoch this client has adopted. A reply
	// stamped with an older one was produced before a command the view has
	// already been told about, so it is not retainable.
	epoch uint64
	debug func(proto.FxReq)
	// debugHandles maps a live handle to the path it was opened for, so a
	// handle-only request can be logged against a name. It is maintained only
	// while a debug hook is installed.
	debugHandles map[uint64]string
	closeOnce    sync.Once
	closeErr     error

	// Write batching (C-31) and write-path observation share the handle map:
	// admission needs to know which path a writable handle was opened for,
	// and the observer needs to know whether a close belongs to a write path.
	batchTargets []string
	handles      map[uint64]*batchHandle
	inflight     []*inflightOp
	batch        *batchRun
	batches      map[uint32]*batchRun
	capCh        chan struct{}
	capSettled   bool
	capSupported bool
	proofGen     uint64
	sessionErr   error
	obs          *writeObserver
}

// fxResult is one request's outcome. The error travels with the reply so a
// request failed by a dying connection reports that connection's cause instead
// of a bare disconnect that hides a rejected handshake.
type fxResult struct {
	resp *proto.FxResp
	err  error
}

// connectionCauseWait bounds how long a failed write waits for the reader's
// verdict. It only elapses when the peer sent nothing readable, so it costs a
// failing request a fifth of a second at worst and never delays a live one.
const connectionCauseWait = 200 * time.Millisecond

// NewFS returns a session client that connects lazily until Close is called.
func NewFS(t Target) *FS {
	ctx, cancel := context.WithCancel(context.Background())
	return &FS{dial: t.DialContext, ctx: ctx, cancel: cancel, pending: make(map[uint32]chan fxResult),
		handles: map[uint64]*batchHandle{}, batches: map[uint32]*batchRun{}}
}

// SetWriteBatch enables C-31 write batching for writes whose opened path lies
// under one of targets. It must be called before the first request; an empty
// list keeps batching off.
func (c *FS) SetWriteBatch(targets []string) {
	c.mu.Lock()
	if len(targets) == 0 {
		c.batchTargets = nil
	} else {
		c.batchTargets = append([]string(nil), targets...)
	}
	c.mu.Unlock()
}

// EnableWriteObservation attaches an RSBX_WRITE_OBSERVATION report at path.
// The report is published by the process that owns the filesystem worker.
func (c *FS) EnableWriteObservation(path, sessionID string) {
	if path == "" {
		return
	}
	c.mu.Lock()
	c.obs = newWriteObserver(path, sessionID, nil)
	c.mu.Unlock()
}

// SetWriteObservationSessionID names the session in the report.
func (c *FS) SetWriteObservationSessionID(sessionID string) {
	c.mu.Lock()
	if c.obs != nil {
		c.obs.sessionID = sessionID
	}
	c.mu.Unlock()
}

// PublishWriteObservation writes the report once, if observation is enabled.
func (c *FS) PublishWriteObservation() error {
	c.mu.Lock()
	obs := c.obs
	c.mu.Unlock()
	if obs == nil {
		return nil
	}
	return obs.Publish()
}

// WriteObservationSnapshot returns the current report records for checks.
func (c *FS) WriteObservationSnapshot() WriteObservation {
	c.mu.Lock()
	obs := c.obs
	c.mu.Unlock()
	return obs.Snapshot()
}

// OnLost registers fn to run whenever a live connection is lost. Callbacks run
// after the client's lock is released, so they may call back into the client.
func (c *FS) OnLost(fn func()) {
	c.mu.Lock()
	c.onLost = append(c.onLost, fn)
	c.mu.Unlock()
}

// Connected reports whether the session connection is live. Before the first
// lazy dial it reports true so a query can establish the connection; after the
// first connection is lost and until a new one is established it reports false.
func (c *FS) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.closed && (!c.connected || c.conn != nil)
}

// SetDebug records every outbound filesystem request before it is written.
// It is a test-only hook for asserting that a path produced no daemon
// file RPC. Handle-only operations (close, fstat, sync, pread/pwrite) are
// reported with the path their handle was opened for, because the request
// itself carries only the handle.
func (c *FS) SetDebug(fn func(proto.FxReq)) {
	c.mu.Lock()
	c.debug = fn
	c.debugHandles = nil
	c.mu.Unlock()
}

// debugNote records the reply side of a request: an open names the handle a
// later handle-only operation will use, and close releases it. Nothing is
// tracked without a hook, so a normal run pays no map maintenance.
func (c *FS) debugNote(req *proto.FxReq, resp *proto.FxResp) {
	if resp == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.debug == nil {
		return
	}
	switch {
	case req.Op == proto.FxOpen && resp.Kind == proto.KHandle && resp.Handle != 0:
		if c.debugHandles == nil {
			c.debugHandles = map[uint64]string{}
		}
		c.debugHandles[resp.Handle] = req.Path
	case req.Op == proto.FxClose && req.Handle != 0:
		delete(c.debugHandles, req.Handle)
	}
}

// SetSession names the session this client belongs to. It must be called
// before the first request; the token is an opaque correlation key, never an
// authorization.
func (c *FS) SetSession(token string) {
	c.mu.Lock()
	c.session = token
	c.mu.Unlock()
}

// SetWatchTargets names the paths the daemon should watch for this client's
// session. Like the session token it must be configured before the connection
// is opened; every later connection repeats the request.
func (c *FS) SetWatchTargets(targets []string) {
	c.mu.Lock()
	c.watchTargets = append([]string(nil), targets...)
	c.mu.Unlock()
}

// OnWatch registers fn to run with the names the daemon watcher reports as
// changed.
func (c *FS) OnWatch(fn func([]string)) {
	c.mu.Lock()
	c.onWatch = append(c.onWatch, fn)
	c.mu.Unlock()
}

// OnWatchFailure registers fn to run when the daemon watcher fails, so the
// view can drop its content cache and fall back to direct remote reads.
func (c *FS) OnWatchFailure(fn func()) {
	c.mu.Lock()
	c.onWatchFailure = append(c.onWatchFailure, fn)
	c.mu.Unlock()
}

// Do performs one filesystem request.
func (c *FS) Do(req *proto.FxReq) (*proto.FxResp, error) {
	return c.doRequest(req)
}

// doOnce performs one request on the current connection and returns the raw
// result along with whether it was actually emitted and how it ended.
func (c *FS) doOnce(req *proto.FxReq) (*proto.FxResp, error, singleMeta) {
	ch, id, conn, gen, err := c.register()
	if err != nil {
		return nil, err, singleMeta{}
	}
	req.ID = id
	c.mu.Lock()
	debug := c.debug
	debugPath := req.Path
	if debugPath == "" && req.Handle != 0 {
		debugPath = c.debugHandles[req.Handle]
	}
	c.mu.Unlock()
	if debug != nil {
		logged := *req
		logged.Path = debugPath
		debug(logged)
	}
	return c.doSingleRequest(req, ch, conn, gen)
}

// doSingleRequest emits one request frame on an already registered pending
// slot and waits for its reply.
func (c *FS) doSingleRequest(req *proto.FxReq, ch chan fxResult, conn net.Conn, gen uint64) (*proto.FxResp, error, singleMeta) {
	meta := singleMeta{}
	c.wmu.Lock()
	if c.ctx.Err() != nil {
		c.wmu.Unlock()
		return nil, net.ErrClosed, meta
	}
	meta.sendMS = c.obsNow()
	werr := proto.WriteFxReq(conn, req)
	c.wmu.Unlock()
	if werr != nil {
		meta.emitted = true
		// A refused peer says why in its last readable bytes, so give the
		// reader a moment to deliver that verdict for this request before the
		// connection is torn down. Otherwise the caller sees only the write
		// symptom (a reset or a broken pipe), which names no cause.
		if res, ok := c.readerVerdict(ch); ok {
			if c.ctx.Err() != nil {
				meta.outcome = "no_reply"
				return nil, net.ErrClosed, meta
			}
			meta.outcome = "no_reply"
			return nil, res, meta
		}
		c.dropConn(conn, gen, werr)
		meta.outcome = "no_reply"
		if c.ctx.Err() != nil {
			return nil, net.ErrClosed, meta
		}
		return nil, fmt.Errorf("rsbx: filesystem connection lost: %w", werr), meta
	}
	meta.emitted = true
	select {
	case <-c.ctx.Done():
		meta.outcome = "no_reply"
		return nil, net.ErrClosed, meta
	case res, ok := <-ch:
		if !ok {
			meta.outcome = "no_reply"
			if c.ctx.Err() != nil {
				return nil, net.ErrClosed, meta
			}
			return nil, errors.New("rsbx: filesystem connection lost"), meta
		}
		if res.err != nil {
			meta.outcome = "no_reply"
			return nil, res.err, meta
		}
		meta.outcome = "reply"
		return res.resp, nil, meta
	}
}

// markStale refuses to let the view retain a reply produced before a command
// the client has already been told about. The daemon stamps each reply with the
// epoch its operation started under; a lower epoch means the session's tree may
// have changed since.
func (c *FS) markStale(resp *proto.FxResp) {
	c.mu.Lock()
	epoch := c.epoch
	c.mu.Unlock()
	if resp.Epoch < epoch {
		resp.Volatile = true
	}
}

// errnoOf maps a daemon error string onto a syscall.Errno.
func errnoOf(s string) syscall.Errno {
	for _, e := range []syscall.Errno{
		syscall.EPERM, syscall.ENOENT, syscall.EACCES, syscall.EEXIST,
		syscall.ENOTDIR, syscall.EISDIR, syscall.EINVAL, syscall.ENOSPC,
		syscall.EROFS, syscall.ENAMETOOLONG, syscall.ENOTEMPTY, syscall.EBUSY,
		syscall.EXDEV, syscall.EIO,
	} {
		if e.Error() == s {
			return e
		}
	}
	return syscall.EIO
}

func (c *FS) register() (chan fxResult, uint32, net.Conn, uint64, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, 0, nil, 0, net.ErrClosed
	}
	if c.sessionErr != nil {
		err := c.sessionErr
		c.mu.Unlock()
		return nil, 0, nil, 0, err
	}
	if c.conn != nil {
		ch, id, conn, gen := c.registerLocked()
		c.mu.Unlock()
		return ch, id, conn, gen, nil
	}
	c.mu.Unlock()

	c.connectMu.Lock()
	defer c.connectMu.Unlock()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, 0, nil, 0, net.ErrClosed
	}
	if c.sessionErr != nil {
		err := c.sessionErr
		c.mu.Unlock()
		return nil, 0, nil, 0, err
	}
	if c.conn == nil {
		c.mu.Unlock()
		conn, err := c.dial(c.ctx)
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			if conn != nil {
				conn.Close()
			}
			return nil, 0, nil, 0, net.ErrClosed
		}
		if err != nil {
			c.mu.Unlock()
			return nil, 0, nil, 0, fmt.Errorf("rsbx: connect to daemon: %w", err)
		}
		session := c.session
		watchTargets := c.watchTargets
		c.mu.Unlock()
		// The session frame must precede the first request on this connection,
		// so it is written under the same lock request writers take before the
		// connection becomes visible to them.
		if session != "" {
			c.wmu.Lock()
			werr := proto.WriteFrame(conn, proto.TSession, proto.SessionPayload(session))
			c.wmu.Unlock()
			if werr != nil {
				conn.Close()
				return nil, 0, nil, 0, fmt.Errorf("rsbx: open session connection: %w", werr)
			}
		}
		if len(watchTargets) != 0 {
			c.wmu.Lock()
			werr := proto.WriteFrame(conn, proto.TWatch, proto.WatchPayload(watchTargets))
			c.wmu.Unlock()
			if werr != nil {
				conn.Close()
				return nil, 0, nil, 0, fmt.Errorf("rsbx: open session watcher: %w", werr)
			}
		}
		// Capability negotiation runs only when the opt-in write batching is
		// configured, so an unconfigured session stays wire-compatible with a
		// peer that predates the frame. The daemon acknowledges before any
		// request result, and nothing batches until that acknowledgement is
		// read.
		c.mu.Lock()
		capCh := make(chan struct{})
		c.capCh = capCh
		c.capSettled = false
		c.capSupported = false
		batchTargets := append([]string(nil), c.batchTargets...)
		c.mu.Unlock()
		if len(batchTargets) != 0 {
			c.wmu.Lock()
			werr := proto.WriteFrame(conn, proto.TCap, proto.CapPayload(proto.CapWriteBatch))
			c.wmu.Unlock()
			if werr != nil {
				conn.Close()
				return nil, 0, nil, 0, fmt.Errorf("rsbx: announce write batch capability: %w", werr)
			}
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			conn.Close()
			return nil, 0, nil, 0, net.ErrClosed
		}
		c.conn = conn
		c.connected = true
		c.gen++
		go c.readLoop(conn, c.gen)
	}
	ch, id, conn, gen := c.registerLocked()
	c.mu.Unlock()
	return ch, id, conn, gen, nil
}

// registerLocked records the waiter atomically with selecting its connection.
func (c *FS) registerLocked() (chan fxResult, uint32, net.Conn, uint64) {
	c.next++
	id := c.next
	ch := make(chan fxResult, 1)
	c.pending[id] = ch
	return ch, id, c.conn, c.gen
}

func (c *FS) readLoop(conn net.Conn, gen uint64) {
	fr := proto.NewFrameReader(conn)
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			// Only the reader of the current generation may reset the
			// connection; a stale reader from a replaced connection must not
			// fail requests that belong to the newer one.
			c.dropConn(conn, gen, err)
			return
		}
		if f.Type == proto.TInvalidate {
			epoch, names, derr := proto.DecodeInvalidate(f.Payload)
			if derr == nil {
				c.adoptEpoch(epoch, names)
			}
			continue
		}
		if f.Type == proto.TWatchEvent {
			kind, names, derr := proto.DecodeWatchEvent(f.Payload)
			if derr == nil {
				c.deliverWatch(kind, names)
			}
			continue
		}
		if f.Type == proto.TCapAck {
			caps, derr := proto.DecodeCap(f.Payload)
			c.mu.Lock()
			if c.conn == conn && c.gen == gen && !c.capSettled {
				c.capSettled = true
				c.capSupported = derr == nil && caps&proto.CapWriteBatch != 0
				if c.capCh != nil {
					close(c.capCh)
				}
			}
			c.mu.Unlock()
			continue
		}
		if f.Type == proto.TBatchResp {
			c.handleBatchResp(conn, gen, f.Payload)
			continue
		}
		if f.Type != proto.TFxResp {
			continue
		}
		resp, err := proto.DecodeFxResp(f.Payload)
		if err != nil {
			continue
		}
		// KData's bytes alias the frame reader's reusable payload buffer; the
		// reply outlives this loop iteration, so give it its own copy.
		if resp.Kind == proto.KData {
			resp.Data = bytes.Clone(resp.Data)
		}
		c.mu.Lock()
		if c.conn != conn || c.gen != gen {
			c.mu.Unlock()
			return
		}
		ch := c.pending[resp.ID]
		delete(c.pending, resp.ID)
		c.mu.Unlock()
		if ch != nil {
			ch <- fxResult{resp: resp}
		}
	}
}

// OnForget registers fn to run with the names the daemon reports as changed by
// one of this session's commands. Only those names leave the view's cache; a
// command that changed nothing reports none.
func (c *FS) OnForget(fn func([]string)) {
	c.mu.Lock()
	c.onForget = append(c.onForget, fn)
	c.mu.Unlock()
}

// adoptEpoch records a mutation epoch announced by the daemon. Replies produced
// before it are marked volatile when they arrive, so they are not retained; the
// view keeps what it already holds, because a command that changed nothing must
// not cost the answers of names it never touched. The names that did change are
// dropped by their own callback.
func (c *FS) adoptEpoch(epoch uint64, names []string) {
	c.mu.Lock()
	if epoch > c.epoch {
		c.epoch = epoch
	}
	callbacks := append([]func([]string){}, c.onForget...)
	c.mu.Unlock()
	if len(names) == 0 {
		return
	}
	for _, fn := range callbacks {
		fn(names)
	}
}

// deliverWatch hands a watcher delivery to its listeners after the lock is
// released, so a callback may call back into the client.
func (c *FS) deliverWatch(kind byte, names []string) {
	c.mu.Lock()
	var watch []func([]string)
	var failure []func()
	if kind == proto.WatchFailure {
		failure = append([]func(){}, c.onWatchFailure...)
	} else {
		watch = append([]func([]string){}, c.onWatch...)
	}
	c.mu.Unlock()
	if kind == proto.WatchFailure {
		for _, fn := range failure {
			fn()
		}
		return
	}
	if len(names) == 0 {
		return
	}
	for _, fn := range watch {
		fn(names)
	}
}

// readerVerdict waits briefly for this request's failure verdict. A refused
// peer reports why in its last readable bytes, and that reason is the one the
// caller needs; the write symptom is only a fallback.
func (c *FS) readerVerdict(ch chan fxResult) (error, bool) {
	select {
	case res := <-ch:
		if res.err != nil {
			return res.err, true
		}
		return nil, false
	case <-time.After(connectionCauseWait):
		return nil, false
	}
}

// dropConn fails requests from this connection only. A stale reader or writer
// must not tear down a replacement connection. A later Do may reconnect, but
// the failed request itself is never retried. Each failed request carries the
// connection's cause, so a rejected handshake surfaces as itself.
func (c *FS) dropConn(conn net.Conn, gen uint64, cause error) {
	c.mu.Lock()
	if c.conn != conn || c.gen != gen {
		c.mu.Unlock()
		return
	}
	c.conn = nil
	c.gen++
	// The next connection starts from whatever epoch its session reports; the
	// retained results this one answered for are already being dropped.
	c.epoch = 0
	// Every handle belonged to this connection's daemon-side descriptor
	// table, which dies with it.
	c.handles = map[uint64]*batchHandle{}
	c.settleCapLocked(false)
	var batchDones []*batchRun
	for id, ch := range c.pending {
		delete(c.pending, id)
		ch <- fxResult{err: fmt.Errorf("rsbx: filesystem connection lost: %w", cause)}
	}
	sentUnresolved := false
	for id, b := range c.batches {
		if b.conn == conn && b.gen == gen {
			if b.started {
				sentUnresolved = true
			}
			delete(c.batches, id)
			batchDones = append(batchDones, c.resolveBatchLocked(b, "no_reply"))
		}
	}
	if sentUnresolved && c.sessionErr == nil {
		c.sessionErr = errors.New("rsbx: filesystem session terminated after a sent batch lost its reply")
	}
	if c.batch != nil && c.batch.conn == conn && c.batch.gen == gen {
		b := c.batch
		c.batch = nil
		batchDones = append(batchDones, c.resolveBatchLocked(b, "no_reply"))
	}
	lost := append([]func(){}, c.onLost...)
	c.mu.Unlock()
	for _, b := range batchDones {
		if b != nil {
			b.abortRun()
		}
	}
	for _, fn := range lost {
		fn()
	}
	conn.Close()
}

// Close permanently shuts the session down. It cancels dialing and fails all
// requests before closing the connection to interrupt blocked reads and writes.
func (c *FS) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.cancel()
		conn := c.conn
		c.conn = nil
		c.gen++
		pending := c.pending
		c.pending = nil
		c.handles = map[uint64]*batchHandle{}
		c.settleCapLocked(false)
		var batchDones []*batchRun
		for id, b := range c.batches {
			delete(c.batches, id)
			batchDones = append(batchDones, c.resolveBatchLocked(b, "no_reply"))
		}
		if c.batch != nil {
			batchDones = append(batchDones, c.resolveBatchLocked(c.batch, "no_reply"))
			c.batch = nil
		}
		c.mu.Unlock()
		for _, b := range batchDones {
			if b != nil {
				b.abortRun()
			}
		}
		for _, ch := range pending {
			close(ch)
		}
		if conn != nil {
			c.closeErr = conn.Close()
		}
	})
	return c.closeErr
}

// ReadFile fetches a whole remote file body via handle open/read/close.
func (c *FS) ReadFile(p string) ([]byte, proto.Attr, error) {
	resp, err := c.Do(&proto.FxReq{
		Op:    proto.FxOpen,
		Path:  p,
		Flags: uint32(syscall.O_RDONLY),
	})
	if err != nil {
		return nil, proto.Attr{}, err
	}
	if resp.Kind == proto.KNone {
		return nil, proto.Attr{}, os.ErrNotExist
	}
	if resp.Kind != proto.KHandle || resp.Handle == 0 {
		return nil, proto.Attr{}, syscall.EIO
	}
	h := resp.Handle
	defer c.Do(&proto.FxReq{Op: proto.FxClose, Handle: h})

	st, err := c.Do(&proto.FxReq{Op: proto.FxFstat, Handle: h})
	if err != nil {
		return nil, proto.Attr{}, err
	}
	attr := st.Attr

	var buf []byte
	for off := int64(0); ; {
		r, err := c.Do(&proto.FxReq{
			Op:     proto.FxPread,
			Handle: h,
			Offset: off,
			Size:   proto.MaxIO,
		})
		if err != nil {
			return nil, proto.Attr{}, err
		}
		n := int64(len(r.Data))
		if r.Count > 0 && int64(r.Count) < n {
			n = int64(r.Count)
		}
		if n == 0 {
			break
		}
		buf = append(buf, r.Data[:n]...)
		off += n
		if n < proto.MaxIO {
			break
		}
	}
	return buf, attr, nil
}

// Stat reports whether the daemon has an entry at p. It opens the path
// read-only, which fails with os.ErrNotExist when the daemon does not have it.
func (c *FS) Stat(p string) (proto.Attr, error) {
	resp, err := c.Do(&proto.FxReq{
		Op:    proto.FxOpen,
		Path:  p,
		Flags: uint32(syscall.O_RDONLY),
	})
	if err != nil {
		return proto.Attr{}, err
	}
	if resp.Kind == proto.KNone {
		return proto.Attr{}, os.ErrNotExist
	}
	if resp.Kind != proto.KHandle || resp.Handle == 0 {
		return proto.Attr{}, syscall.EIO
	}
	h := resp.Handle
	defer c.Do(&proto.FxReq{Op: proto.FxClose, Handle: h})
	st, err := c.Do(&proto.FxReq{Op: proto.FxFstat, Handle: h})
	if err != nil {
		return proto.Attr{}, err
	}
	return st.Attr, nil
}

// WriteFile replaces a remote file body via handle open/write/close.
func (c *FS) WriteFile(p string, data []byte) error {
	resp, err := c.Do(&proto.FxReq{
		Op:    proto.FxOpen,
		Path:  p,
		Flags: uint32(syscall.O_WRONLY | syscall.O_CREAT | syscall.O_TRUNC),
		Mode:  0o644,
	})
	if err != nil {
		return err
	}
	if resp.Kind != proto.KHandle || resp.Handle == 0 {
		return syscall.EIO
	}
	h := resp.Handle
	defer c.Do(&proto.FxReq{Op: proto.FxClose, Handle: h})

	for off := 0; off < len(data); {
		end := off + proto.MaxIO
		if end > len(data) {
			end = len(data)
		}
		if _, err := c.Do(&proto.FxReq{
			Op:     proto.FxPwrite,
			Handle: h,
			Offset: int64(off),
			Data:   data[off:end],
		}); err != nil {
			return err
		}
		off = end
	}
	return nil
}
