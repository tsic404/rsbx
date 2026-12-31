package rpc

import (
	"errors"
	"fmt"
	"net"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"rsbx/internal/proto"
)

const (
	batchMaxItems    = 32
	batchMaxBytes    = 65536
	capabilityWait   = 50 * time.Millisecond
	maxFrameTripWire = proto.MaxFrame
)

// batchWindow is the collection window from the first admitted write. It is a
// variable only so tests can widen it deterministically; production keeps 1ms.
var batchWindow = time.Millisecond

type singleMeta struct {
	emitted bool
	sendMS  int64
	outcome string
}

type batchHandle struct {
	path       string
	writable   bool
	appendOnly bool
	regular    bool
	dev, ino   uint64
	actualPath string
	verified   bool
	proofGen   uint64
}

// opDesc identifies what an operation can observe or change, so a later
// operation can decide conservatively whether it is related to an unresolved
// earlier one. A descriptor that cannot be placed is global and related to
// everything.
type opDesc struct {
	handle    uint64
	paths     []string
	dev, ino  uint64
	dirAffect bool
	global    bool
	// unknownFile marks a name-based operation whose target inode is not
	// known before the daemon answers. Hardlinks can put the same inode under
	// any name, so such an operation is related to every unresolved handle
	// operation even when the names differ.
	unknownFile bool
}

type inflightOp struct {
	desc  opDesc
	done  chan struct{}
	batch *batchRun
	// stagedCh closes when a write has decided whether it joined a batch or
	// fell back to single. Later writes wait for that decision so they can join
	// the same collecting batch in acceptance order.
	staged   bool
	stagedCh chan struct{}
}

type batchItem struct {
	id        uint32
	req       *proto.FxReq
	ch        chan fxResult
	desc      opDesc
	batch     *batchRun
	submitMS  int64
	collectMS int64
	mode      string
	proofPath string
	result    fxResult
	done      chan struct{}
}

type batchRun struct {
	conn      net.Conn
	gen       uint64
	items     []*batchItem
	bytes     int
	sealed    bool
	resolved  bool
	single    bool
	frameID   uint32
	outcome   string
	done      chan struct{}
	doneOnce  sync.Once
	abort     chan struct{}
	resp      chan struct{}
	abortOnce sync.Once
	respOnce  sync.Once
	abortSeen atomic.Bool
	timer     *time.Timer
	deadline  time.Time
	started   bool
}

func (b *batchRun) closeDone() { b.doneOnce.Do(func() { close(b.done) }) }
func (b *batchRun) abortRun() {
	b.abortOnce.Do(func() {
		b.abortSeen.Store(true)
		close(b.abort)
	})
}
func (b *batchRun) markResp() { b.respOnce.Do(func() { close(b.resp) }) }

func (c *FS) obsNow() int64 {
	c.mu.Lock()
	obs := c.obs
	c.mu.Unlock()
	if obs == nil {
		return 0
	}
	return obs.now()
}

func (c *FS) obsNowLocked() int64 {
	if c.obs == nil {
		return 0
	}
	return c.obs.now()
}

func (c *FS) logDebug(req *proto.FxReq) {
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
}

func (c *FS) trackHandle(req *proto.FxReq, resp *proto.FxResp) {
	if resp == nil {
		return
	}
	switch {
	case req.Op == proto.FxOpen && resp.Kind == proto.KHandle && resp.Handle != 0:
		writable := req.Flags&uint32(syscall.O_WRONLY|syscall.O_RDWR|syscall.O_TRUNC|syscall.O_APPEND|syscall.O_CREAT) != 0
		h := &batchHandle{path: req.Path, writable: writable,
			appendOnly: req.Flags&uint32(syscall.O_APPEND) != 0,
			regular:    resp.Attr.Mode&0o170000 == proto.SIFREG,
			dev:        resp.Attr.Dev, ino: resp.Attr.Ino}
		c.mu.Lock()
		if c.handles == nil {
			c.handles = map[uint64]*batchHandle{}
		}
		c.handles[resp.Handle] = h
		c.mu.Unlock()
	case req.Op == proto.FxClose && req.Handle != 0:
		c.mu.Lock()
		delete(c.handles, req.Handle)
		c.mu.Unlock()
	}
}

// finishResponse applies the same reply rules as the single-request path:
// retainability, handle bookkeeping and errno mapping.
func (c *FS) finishResponse(req *proto.FxReq, resp *proto.FxResp, err error) (*proto.FxResp, error) {
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, errors.New("rsbx: filesystem connection lost")
	}
	c.trackHandle(req, resp)
	c.debugNote(req, resp)
	c.markStale(resp)
	if resp.Kind != proto.KErr && resp.Errno == 0 {
		switch req.Op {
		case proto.FxRename, proto.FxUnlink, proto.FxRmdir, proto.FxLink, proto.FxSymlink:
			c.invalidateHandlePaths()
		}
	}
	if resp.Kind == proto.KErr || resp.Errno != 0 {
		errno := syscall.Errno(resp.Errno)
		if errno == 0 {
			errno = errnoOf(resp.Err)
		}
		return resp, errno
	}
	return resp, nil
}

// invalidateHandlePaths revokes every path proof after a name mutation. A
// rename, link or unlink can move or delete the dentry an open descriptor
// names, so a proof obtained before it must be resolved again.
func (c *FS) invalidateHandlePaths() {
	c.mu.Lock()
	c.proofGen++
	for _, h := range c.handles {
		h.verified = false
		h.actualPath = ""
		h.proofGen = 0
	}
	c.mu.Unlock()
}

func classifyWriteOp(req *proto.FxReq) string {
	switch req.Op {
	case proto.FxPwrite:
		return "write"
	case proto.FxFsync:
		if req.Arg == "flush" {
			return "flush"
		}
		return "fsync"
	case proto.FxClose:
		return "close"
	case proto.FxFtruncate, proto.FxTruncate:
		return "truncate"
	case proto.FxRename:
		return "rename"
	case proto.FxUnlink:
		return "unlink"
	case proto.FxOpen:
		if req.Flags&uint32(syscall.O_CREAT) != 0 {
			return "create"
		}
	}
	return ""
}

func writeResult(op string, req *proto.FxReq, resp *proto.FxResp, err error) string {
	if err != nil || resp == nil {
		return "error"
	}
	if resp.Kind == proto.KErr || resp.Errno != 0 {
		return "error"
	}
	if op == "write" && resp.Count < uint32(len(req.Data)) {
		return "short"
	}
	return "ok"
}

func (c *FS) trackedWritable(handle uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	h := c.handles[handle]
	return h != nil && h.writable
}

func (c *FS) handleFor(handle uint64) *batchHandle {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.handles[handle]
}

func pathUnderTargets(p string, targets []string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	clean := path.Clean(p)
	for _, t := range targets {
		t = path.Clean(t)
		if clean == t || strings.HasPrefix(clean, t+"/") {
			return true
		}
	}
	return false
}

func isAncestor(a, b string) bool {
	if a == b {
		return false
	}
	if a == "/" {
		return strings.HasPrefix(b, "/")
	}
	return strings.HasPrefix(b, a+"/")
}

func related(a, b opDesc) bool {
	if a.global || b.global {
		return true
	}
	if a.handle != 0 && b.handle != 0 && a.handle == b.handle {
		return true
	}
	if a.dev != 0 && b.dev != 0 && a.dev == b.dev && a.ino == b.ino {
		return true
	}
	if a.unknownFile && hasFileIdentity(b) || b.unknownFile && hasFileIdentity(a) {
		return true
	}
	for _, pa := range a.paths {
		for _, pb := range b.paths {
			if pa == "" || pb == "" {
				continue
			}
			if pa == pb || isAncestor(pa, pb) || isAncestor(pb, pa) {
				return true
			}
			if (a.dirAffect || b.dirAffect) && path.Dir(pa) == path.Dir(pb) {
				return true
			}
			if a.dirAffect && path.Dir(pa) == pb {
				return true
			}
			if b.dirAffect && path.Dir(pb) == pa {
				return true
			}
		}
	}
	return false
}

func hasFileIdentity(d opDesc) bool {
	return d.handle != 0 || d.dev != 0 || d.ino != 0
}

func relatedToBatch(desc opDesc, b *batchRun) bool {
	if b == nil {
		return false
	}
	for _, it := range b.items {
		if related(desc, it.desc) {
			return true
		}
	}
	return false
}

func (c *FS) descForReq(req *proto.FxReq) opDesc {
	d := opDesc{handle: req.Handle}
	switch req.Op {
	case proto.FxPwrite, proto.FxPread, proto.FxClose, proto.FxFsync,
		proto.FxFstat, proto.FxFtruncate, proto.FxFchmod, proto.FxFutimes,
		proto.FxGetlk, proto.FxSetlk, proto.FxSetlkw:
		h := c.handleFor(req.Handle)
		if h != nil {
			if h.path != "" {
				d.paths = append(d.paths, h.path)
			}
			d.dev, d.ino = h.dev, h.ino
		} else if req.Handle != 0 {
			d.global = true
		}
	case proto.FxList, proto.FxOpen, proto.FxMkdir, proto.FxUnlink, proto.FxRename,
		proto.FxTruncate, proto.FxChmod, proto.FxUtimes, proto.FxSymlink,
		proto.FxLink, proto.FxRmdir:
		d.dirAffect = req.Op != proto.FxOpen || req.Flags&uint32(syscall.O_CREAT) != 0
		d.unknownFile = true
		if req.Path != "" {
			d.paths = append(d.paths, req.Path)
		}
		if strings.HasPrefix(req.Arg, "/") {
			d.paths = append(d.paths, req.Arg)
		}
	default:
		d.unknownFile = true
		if req.Path != "" {
			d.paths = append(d.paths, req.Path)
		}
	}
	return d
}

func (c *FS) writeDesc(req *proto.FxReq) opDesc {
	d := opDesc{handle: req.Handle}
	h := c.handleFor(req.Handle)
	if h == nil {
		d.global = true
		return d
	}
	if h.path != "" {
		d.paths = append(d.paths, h.path)
	}
	d.dev, d.ino = h.dev, h.ino
	return d
}

func (c *FS) requestAdmissible(req *proto.FxReq, targets []string) bool {
	if len(req.Data) < 1 || len(req.Data) > batchMaxBytes {
		return false
	}
	if req.Offset < 0 {
		return false
	}
	h := c.handleFor(req.Handle)
	if h == nil || !h.writable || !h.regular || h.appendOnly || h.path == "" {
		return false
	}
	return pathUnderTargets(h.path, targets)
}

func (c *FS) beginInflight(desc opDesc) *inflightOp {
	entry := &inflightOp{desc: desc, done: make(chan struct{}), stagedCh: make(chan struct{})}
	c.mu.Lock()
	c.inflight = append(c.inflight, entry)
	c.mu.Unlock()
	return entry
}

func (c *FS) stageInflight(entry *inflightOp) {
	c.mu.Lock()
	if entry.stagedCh != nil && !entry.staged {
		entry.staged = true
		close(entry.stagedCh)
	}
	c.mu.Unlock()
}

func (c *FS) finishInflight(entry *inflightOp) {
	c.mu.Lock()
	if entry.stagedCh != nil && !entry.staged {
		entry.staged = true
		close(entry.stagedCh)
	}
	for i, op := range c.inflight {
		if op == entry {
			c.inflight = append(c.inflight[:i], c.inflight[i+1:]...)
			break
		}
	}
	c.mu.Unlock()
	close(entry.done)
}

// waitForFallback preserves the accepted position of a write that cannot join
// a batch. It waits for every earlier related operation and seals a related
// collecting batch before the single send, while its own inflight entry keeps
// later operations behind it.
func (c *FS) waitForFallback(entry *inflightOp, conn net.Conn, gen uint64) error {
	for {
		if err := c.ctx.Err(); err != nil {
			return net.ErrClosed
		}
		var waits []chan struct{}
		c.mu.Lock()
		for _, op := range c.inflight {
			if op == entry {
				break
			}
			if related(entry.desc, op.desc) {
				waits = append(waits, op.done)
			}
		}
		if b := c.batch; b != nil && b.conn == conn && b.gen == gen && relatedToBatch(entry.desc, b) {
			if !b.sealed {
				c.sealBatchLocked(b)
			}
			waits = append(waits, b.done)
		}
		c.mu.Unlock()
		if len(waits) == 0 {
			return nil
		}
		if err := c.waitChans(waits); err != nil {
			return err
		}
	}
}

// resolveActualPath asks the daemon where the descriptor points now. The
// answer is read from /proc/self/fd on the daemon side and cannot be spoofed
// by the client's original open name after a rename or symlink resolution.
func (c *FS) resolveActualPath(handle uint64) (string, bool) {
	ch, id, conn, gen, err := c.register()
	if err != nil {
		return "", false
	}
	req := &proto.FxReq{ID: id, Op: proto.FxHpath, Handle: handle}
	c.logDebug(req)
	resp, err, _ := c.doSingleRequest(req, ch, conn, gen)
	if err != nil || resp == nil || resp.Kind != proto.KLink {
		return "", false
	}
	return string(resp.Data), true
}

// actualTargetUnder requires both the opened path and the daemon-confirmed
// current path to be inside the configured targets. A move the client could
// not prove is resolved again; an unconfirmed target stays on the single path.
func (c *FS) actualTargetUnder(handle uint64, targets []string) bool {
	c.mu.Lock()
	h := c.handles[handle]
	if h == nil {
		c.mu.Unlock()
		return false
	}
	if pathUnderTargets(h.path, targets) && h.verified && pathUnderTargets(h.actualPath, targets) {
		c.mu.Unlock()
		return true
	}
	gen := c.proofGen
	c.mu.Unlock()
	p, ok := c.resolveActualPath(handle)
	if !ok || !pathUnderTargets(p, targets) {
		return false
	}
	c.mu.Lock()
	h = c.handles[handle]
	if h == nil || c.proofGen != gen || !pathUnderTargets(h.path, targets) {
		c.mu.Unlock()
		return false
	}
	h.actualPath = p
	h.verified = true
	h.proofGen = gen
	c.mu.Unlock()
	return true
}

func (c *FS) proofPathFor(handle uint64) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	h := c.handles[handle]
	if h == nil || !h.verified {
		return ""
	}
	return h.actualPath
}

// verifyOpenedHandle records the daemon's current path for a writable open
// while the open is still the caller's operation. Later writes reuse that
// proof till a name mutation revokes it, so admission adds no per-write RTT.
func (c *FS) verifyOpenedHandle(handle uint64) {
	c.mu.Lock()
	h := c.handles[handle]
	if h == nil || !h.writable || len(c.batchTargets) == 0 || !c.capSettled || !c.capSupported || h.verified || !pathUnderTargets(h.path, c.batchTargets) {
		c.mu.Unlock()
		return
	}
	gen := c.proofGen
	c.mu.Unlock()
	p, ok := c.resolveActualPath(handle)
	if !ok {
		return
	}
	c.mu.Lock()
	h = c.handles[handle]
	if h != nil && c.proofGen == gen {
		h.actualPath = p
		h.verified = true
		h.proofGen = gen
	}
	c.mu.Unlock()
}

func (c *FS) recordWriteOp(op, result string, startMS int64, mode string, collectMS int64) {
	c.mu.Lock()
	obs := c.obs
	c.mu.Unlock()
	if obs == nil || op == "" {
		return
	}
	lat := c.obsNow() - startMS
	if lat < 0 {
		lat = 0
	}
	obs.addOp(WriteOpRecord{Op: op, Result: result, StartMS: startMS, LatencyMS: lat, Mode: mode, CollectMS: collectMS})
}

func (c *FS) recordWriteExchange(op string, sendMS int64, mode string, items int, payload int64, outcome string, reason *string) {
	c.mu.Lock()
	obs := c.obs
	c.mu.Unlock()
	if obs == nil {
		return
	}
	obs.addExchange(WriteExchange{Op: op, SendMS: sendMS, Mode: mode, Items: items, PayloadBytes: payload, Outcome: outcome, Reason: reason})
}

func (c *FS) singleReason() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.batchTargets) == 0 {
		return "disabled"
	}
	if !c.capSupported {
		return "unsupported"
	}
	return "ineligible"
}

func (c *FS) doRequest(req *proto.FxReq) (*proto.FxResp, error) {
	startMS := c.obsNow()
	kind := classifyWriteOp(req)
	if kind == "close" && !c.trackedWritable(req.Handle) {
		kind = ""
	}
	if kind == "write" {
		return c.doBatchedWrite(req, startMS)
	}
	return c.doOther(req, startMS, kind)
}

func (c *FS) prepareSingleOp(desc opDesc, skipInflight bool) (func(), error) {
	var added *inflightOp
	c.mu.Lock()
	if len(c.batchTargets) > 0 && !skipInflight {
		added = &inflightOp{desc: desc, done: make(chan struct{})}
		c.inflight = append(c.inflight, added)
	}
	c.mu.Unlock()
	release := func() {
		if added == nil {
			return
		}
		c.mu.Lock()
		for i, op := range c.inflight {
			if op == added {
				c.inflight = append(c.inflight[:i], c.inflight[i+1:]...)
				break
			}
		}
		c.mu.Unlock()
		close(added.done)
	}
	for {
		if err := c.ctx.Err(); err != nil {
			release()
			return nil, net.ErrClosed
		}
		var waits []chan struct{}
		c.mu.Lock()
		confirmed := len(c.batchTargets) > 0 && c.capSettled && c.capSupported
		if confirmed && !skipInflight {
			for _, op := range c.inflight {
				if op == added {
					break
				}
				if related(desc, op.desc) {
					waits = append(waits, op.done)
				}
			}
		}
		if b := c.batch; confirmed && b != nil && b.conn == c.conn && b.gen == c.gen {
			if b.abortSeen.Load() {
				if b.sealed {
					waits = append(waits, b.done)
				} else {
					waits = append(waits, b.abort)
				}
			} else if relatedToBatch(desc, b) {
				if !b.sealed {
					c.sealBatchLocked(b)
				}
				waits = append(waits, b.done)
			}
		}
		if len(waits) > 0 {
			c.mu.Unlock()
			if err := c.waitChans(waits); err != nil {
				release()
				return nil, err
			}
			continue
		}
		c.mu.Unlock()
		break
	}
	return release, nil
}

func (c *FS) waitChans(chans []chan struct{}) error {
	for _, ch := range chans {
		select {
		case <-ch:
		case <-c.ctx.Done():
			return net.ErrClosed
		}
	}
	return nil
}

func (c *FS) doOther(req *proto.FxReq, startMS int64, kind string) (*proto.FxResp, error) {
	desc := c.descForReq(req)
	skipInflight := req.Op == proto.FxGetlk || req.Op == proto.FxSetlk || req.Op == proto.FxSetlkw
	release, err := c.prepareSingleOp(desc, skipInflight)
	if err != nil {
		if kind != "" {
			c.recordWriteOp(kind, "error", startMS, "none", 0)
		}
		return nil, err
	}
	defer release()
	rawResp, rawErr, meta := c.doOnce(req)
	resp, ferr := c.finishResponse(req, rawResp, rawErr)
	if ferr == nil && req.Op == proto.FxOpen && resp != nil && resp.Kind == proto.KHandle {
		c.verifyOpenedHandle(resp.Handle)
	}
	recordKind := kind
	if kind == "create" && ferr == nil && resp != nil && !resp.Created {
		recordKind = ""
	}
	if recordKind != "" {
		result := writeResult(recordKind, req, resp, ferr)
		mode := "none"
		if meta.emitted {
			mode = "single"
		}
		c.recordWriteOp(recordKind, result, startMS, mode, 0)
		if meta.emitted {
			reason := c.singleReason()
			c.recordWriteExchange(recordKind, meta.sendMS, "single", 1, 0, meta.outcome, &reason)
		}
	}
	return resp, ferr
}

func (c *FS) sendWriteSingle(req *proto.FxReq, startMS int64, reason string) (*proto.FxResp, error) {
	ch, id, conn, gen, err := c.register()
	if err != nil {
		c.recordWriteOp("write", "error", startMS, "none", 0)
		return nil, err
	}
	req.ID = id
	c.logDebug(req)
	return c.sendWriteSingleAfterRegister(req, startMS, ch, conn, gen, reason)
}

func (c *FS) sendWriteSingleAfterRegister(req *proto.FxReq, startMS int64, ch chan fxResult, conn net.Conn, gen uint64, reason string) (*proto.FxResp, error) {
	rawResp, rawErr, meta := c.doSingleRequest(req, ch, conn, gen)
	resp, ferr := c.finishResponse(req, rawResp, rawErr)
	result := writeResult("write", req, resp, ferr)
	mode := "none"
	if meta.emitted {
		mode = "single"
	}
	c.recordWriteOp("write", result, startMS, mode, 0)
	if meta.emitted {
		r := reason
		c.recordWriteExchange("write", meta.sendMS, "single", 1, int64(len(req.Data)), meta.outcome, &r)
	}
	return resp, ferr
}

func (c *FS) waitBatchCapability(conn net.Conn, gen uint64) bool {
	c.mu.Lock()
	if c.conn != conn || c.gen != gen {
		c.mu.Unlock()
		return false
	}
	if c.capSettled {
		ok := c.capSupported
		c.mu.Unlock()
		return ok
	}
	ch := c.capCh
	c.mu.Unlock()
	if ch == nil {
		return false
	}
	timer := time.NewTimer(capabilityWait)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		// A peer that does not acknowledge within the capability wait is
		// settled as unsupported for this connection. Without that, every
		// later write would start and wait a new timer on a healthy old peer.
		c.mu.Lock()
		if c.conn == conn && c.gen == gen && !c.capSettled {
			c.capSettled = true
			c.capSupported = false
			if c.capCh != nil {
				close(c.capCh)
			}
		}
		c.mu.Unlock()
	case <-c.ctx.Done():
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn == conn && c.gen == gen && c.capSupported
}

func (c *FS) doBatchedWrite(req *proto.FxReq, startMS int64) (*proto.FxResp, error) {
	c.mu.Lock()
	targets := append([]string(nil), c.batchTargets...)
	c.mu.Unlock()
	desc := c.writeDesc(req)
	if len(targets) == 0 {
		return c.sendWriteSingle(req, startMS, "disabled")
	}
	ch, id, conn, gen, err := c.register()
	if err != nil {
		c.recordWriteOp("write", "error", startMS, "none", 0)
		return nil, err
	}
	req.ID = id
	c.logDebug(req)
	if !c.waitBatchCapability(conn, gen) {
		return c.sendWriteSingleAfterRegister(req, startMS, ch, conn, gen, "unsupported")
	}
	entry := c.beginInflight(desc)
	defer c.finishInflight(entry)
	if !c.requestAdmissible(req, targets) {
		c.stageInflight(entry)
		if perr := c.waitForFallback(entry, conn, gen); perr != nil {
			c.recordWriteOp("write", "error", startMS, "none", 0)
			return nil, perr
		}
		return c.sendWriteSingleAfterRegister(req, startMS, ch, conn, gen, "ineligible")
	}
	if !c.actualTargetUnder(req.Handle, targets) {
		c.stageInflight(entry)
		if perr := c.waitForFallback(entry, conn, gen); perr != nil {
			c.recordWriteOp("write", "error", startMS, "none", 0)
			return nil, perr
		}
		return c.sendWriteSingleAfterRegister(req, startMS, ch, conn, gen, "ineligible")
	}
	proof := c.proofPathFor(req.Handle)
	if proof == "" {
		c.stageInflight(entry)
		if perr := c.waitForFallback(entry, conn, gen); perr != nil {
			c.recordWriteOp("write", "error", startMS, "none", 0)
			return nil, perr
		}
		return c.sendWriteSingleAfterRegister(req, startMS, ch, conn, gen, "ineligible")
	}
	item := &batchItem{id: id, req: req, ch: ch, desc: desc, proofPath: proof, submitMS: c.obsNow(), mode: "none", done: make(chan struct{})}
	joined, reason := c.submitWriteItem(item, conn, gen, entry)
	c.stageInflight(entry)
	if joined {
		go c.awaitBatchItem(item)
	}
	if !joined {
		return c.sendWriteSingleAfterRegister(req, startMS, ch, conn, gen, reason)
	}
	select {
	case <-item.done:
	case <-c.ctx.Done():
		<-item.done
	}
	resp, ferr := c.finishResponse(req, item.result.resp, item.result.err)
	if resp != nil && item.mode == "batch" {
		resp.Batched = true
	}
	if item.batch != nil {
		if item.batch.sealed {
			<-item.batch.done
		} else {
			select {
			case <-item.batch.done:
			case <-item.batch.abort:
				if item.batch.sealed {
					<-item.batch.done
				}
			}
		}
	}
	result := writeResult("write", req, resp, ferr)
	mode := item.mode
	if mode == "" {
		mode = "none"
	}
	c.recordWriteOp("write", result, startMS, mode, item.collectMS)
	return resp, ferr
}

func (c *FS) submitWriteItem(item *batchItem, conn net.Conn, gen uint64, self *inflightOp) (bool, string) {
	forcedSingle := false
	for {
		if c.ctx.Err() != nil {
			return false, "batch_unavailable"
		}
		var waits []chan struct{}
		var stageWaits []chan struct{}
		joined := false
		reason := "batch_unavailable"
		c.mu.Lock()
		if !forcedSingle {
			for _, op := range c.inflight {
				if op == self {
					break
				}
				if !related(item.desc, op.desc) {
					continue
				}
				if op.stagedCh != nil && !op.staged {
					stageWaits = append(stageWaits, op.stagedCh)
					continue
				}
				if b := c.batch; b != nil && op.batch == b && !b.sealed && b.conn == conn && b.gen == gen {
					continue
				}
				waits = append(waits, op.done)
			}
			if len(waits) > 0 {
				forcedSingle = true
			}
		}
		if len(stageWaits) > 0 {
			c.mu.Unlock()
			if err := c.waitChans(stageWaits); err != nil {
				return false, reason
			}
			continue
		}
		if len(waits) == 0 {
			b := c.batch
			if b != nil && (b.conn != conn || b.gen != gen) {
				forcedSingle = true
				waits = append(waits, b.done)
			} else if b != nil && b.abortSeen.Load() {
				forcedSingle = true
				if b.sealed {
					waits = append(waits, b.done)
				} else {
					waits = append(waits, b.abort)
				}
			} else if b == nil {
				if !forcedSingle {
					win := batchWindow
					b = &batchRun{conn: conn, gen: gen, items: []*batchItem{item}, bytes: len(item.req.Data),
						done: make(chan struct{}), abort: make(chan struct{}), resp: make(chan struct{}),
						deadline: time.Now().Add(win)}
					item.batch = b
					self.batch = b
					b.timer = time.AfterFunc(win, func() { c.onBatchTimer(b) })
					c.batch = b
					joined = true
					if len(b.items) >= batchMaxItems || b.bytes >= batchMaxBytes {
						c.sealBatchLocked(b)
					}
				}
			} else {
				if !b.sealed && !time.Now().Before(b.deadline) {
					c.sealBatchLocked(b)
				}
				rel := relatedToBatch(item.desc, b)
				if forcedSingle {
					if rel {
						if !b.sealed {
							c.sealBatchLocked(b)
						}
						waits = append(waits, b.done)
					}
				} else if b.sealed {
					if rel {
						forcedSingle = true
						waits = append(waits, b.done)
					}
				} else if len(b.items) < batchMaxItems && b.bytes+len(item.req.Data) <= batchMaxBytes {
					b.items = append(b.items, item)
					item.batch = b
					self.batch = b
					b.bytes += len(item.req.Data)
					joined = true
					if len(b.items) >= batchMaxItems || b.bytes >= batchMaxBytes {
						c.sealBatchLocked(b)
					}
				} else {
					c.sealBatchLocked(b)
					if rel {
						forcedSingle = true
						waits = append(waits, b.done)
					}
				}
			}
		}
		c.mu.Unlock()
		if len(waits) > 0 {
			if err := c.waitChans(waits); err != nil {
				return false, reason
			}
			continue
		}
		return joined, reason
	}
}

func (c *FS) awaitBatchItem(item *batchItem) {
	select {
	case res, ok := <-item.ch:
		if !ok {
			if c.ctx.Err() != nil {
				res = fxResult{err: net.ErrClosed}
			} else {
				res = fxResult{err: errors.New("rsbx: filesystem connection lost")}
			}
		}
		item.result = res
	case <-c.ctx.Done():
		item.result = fxResult{err: net.ErrClosed}
	}
	close(item.done)
}

func (c *FS) onBatchTimer(b *batchRun) {
	c.mu.Lock()
	if c.batch != b || b.sealed || b.resolved || b.abortSeen.Load() {
		c.mu.Unlock()
		return
	}
	c.sealBatchLocked(b)
	c.mu.Unlock()
}

func (c *FS) sealBatchLocked(b *batchRun) {
	if b.sealed || b.resolved || b.abortSeen.Load() {
		return
	}
	b.sealed = true
	now := c.obsNowLocked()
	for _, it := range b.items {
		it.collectMS = now - it.submitMS
		if it.collectMS < 0 {
			it.collectMS = 0
		}
	}
	if b.timer != nil {
		b.timer.Stop()
	}
	go c.runSealedBatch(b)
}

func (c *FS) runSealedBatch(b *batchRun) {
	if b.abortSeen.Load() {
		c.finishBatch(b, "no_reply")
		return
	}
	if len(b.items) == 1 {
		b.items[0].mode = "single"
		c.runSingleBatch(b)
		return
	}
	for _, it := range b.items {
		it.mode = "batch"
	}
	c.runMultiBatch(b)
}

func (c *FS) resolveBatchLocked(b *batchRun, outcome string) *batchRun {
	if b == nil || b.resolved {
		return b
	}
	b.resolved = true
	b.outcome = outcome
	return b
}

// peekBatchOutcome returns the settled outcome without releasing the batch.
// It is read before finishBatch so the exchange record and the wake-up order
// stay consistent.
func (c *FS) peekBatchOutcome(b *batchRun, fallback string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if b.resolved && b.outcome != "" {
		return b.outcome
	}
	return fallback
}

// finishBatch threads the batch's final outcome and clears it from the active
// slot before waking anyone waiting for the batch to settle.
func (c *FS) finishBatch(b *batchRun, outcome string) string {
	c.mu.Lock()
	if c.batch == b {
		c.batch = nil
	}
	if b.frameID != 0 {
		delete(c.batches, b.frameID)
	}
	c.resolveBatchLocked(b, outcome)
	final := b.outcome
	c.mu.Unlock()
	b.closeDone()
	return final
}

func (c *FS) runSingleBatch(b *batchRun) {
	item := b.items[0]
	var sendMS int64
	emitted := false
	if b.abortSeen.Load() {
		c.finishBatch(b, "no_reply")
		return
	}
	c.wmu.Lock()
	if c.ctx.Err() == nil {
		emitted = true
		sendMS = c.obsNow()
		if err := proto.WriteFxReq(b.conn, item.req); err != nil {
			c.wmu.Unlock()
			c.dropConn(b.conn, b.gen, err)
		} else {
			c.wmu.Unlock()
		}
	} else {
		c.wmu.Unlock()
	}
	outcome := "no_reply"
	if emitted {
		select {
		case <-item.done:
			if item.result.err == nil && item.result.resp != nil {
				outcome = "reply"
			}
		case <-b.abort:
		case <-c.ctx.Done():
		}
	} else {
		select {
		case <-item.done:
		case <-b.abort:
		case <-c.ctx.Done():
		}
	}
	if emitted {
		reason := "singleton"
		c.recordWriteExchange("write", sendMS, "single", 1, int64(len(item.req.Data)), c.peekBatchOutcome(b, outcome), &reason)
	}
	c.finishBatch(b, outcome)
}

func (c *FS) runMultiBatch(b *batchRun) {
	c.mu.Lock()
	if c.batch != b {
		c.mu.Unlock()
		c.finishBatch(b, "no_reply")
		return
	}
	if b.abortSeen.Load() {
		c.mu.Unlock()
		c.finishBatch(b, "no_reply")
		return
	}
	c.next++
	b.frameID = c.next
	if c.batches == nil {
		c.batches = map[uint32]*batchRun{}
	}
	c.batches[b.frameID] = b
	c.mu.Unlock()
	reqs := make([]*proto.FxReq, 0, len(b.items))
	var payload int64
	for _, it := range b.items {
		cp := *it.req
		cp.Path = it.proofPath
		reqs = append(reqs, &cp)
		payload += int64(len(it.req.Data))
	}
	frame := (&proto.BatchReq{ID: b.frameID, Items: reqs}).Encode()
	if len(frame) > maxFrameTripWire {
		c.finishBatch(b, "no_reply")
		return
	}
	var sendMS int64
	emitted := false
	c.wmu.Lock()
	if c.ctx.Err() == nil {
		c.mu.Lock()
		live := !c.closed && c.sessionErr == nil && c.conn == b.conn && c.gen == b.gen
		if live {
			b.started = true
		}
		c.mu.Unlock()
		if live {
			emitted = true
			sendMS = c.obsNow()
			if err := proto.WriteFrame(b.conn, proto.TBatchReq, frame); err != nil {
				c.wmu.Unlock()
				c.dropConn(b.conn, b.gen, err)
			} else {
				c.wmu.Unlock()
			}
		} else {
			c.wmu.Unlock()
		}
	} else {
		c.wmu.Unlock()
	}
	if emitted {
		select {
		case <-b.resp:
		case <-b.abort:
		case <-c.ctx.Done():
		}
	}
	if emitted {
		c.recordWriteExchange("write", sendMS, "batch", len(b.items), payload, c.peekBatchOutcome(b, "no_reply"), nil)
	}
	c.finishBatch(b, "no_reply")
}

func (c *FS) settleCapLocked(supported bool) {
	if c.capSettled {
		if !supported {
			c.capSupported = false
		}
		return
	}
	c.capSettled = true
	c.capSupported = supported
	if c.capCh != nil {
		close(c.capCh)
	}
}

func (c *FS) handleBatchResp(conn net.Conn, gen uint64, payload []byte) {
	resp, derr := proto.DecodeBatchResp(payload)
	if derr != nil {
		c.invalidateConnBatches(conn, gen, fmt.Errorf("rsbx: invalid batch response: %w", derr))
		return
	}
	c.mu.Lock()
	if c.conn != conn || c.gen != gen {
		c.mu.Unlock()
		return
	}
	b := c.batches[resp.ID]
	valid := false
	var expected map[uint32]*batchItem
	if b != nil && len(resp.Items) == len(b.items) {
		expected = make(map[uint32]*batchItem, len(b.items))
		for _, it := range b.items {
			expected[it.id] = it
		}
		valid = true
		seen := make(map[uint32]bool, len(resp.Items))
		for _, ir := range resp.Items {
			it := expected[ir.ID]
			if it == nil || seen[ir.ID] || (ir.Kind != proto.KOk && ir.Kind != proto.KErr) {
				valid = false
				break
			}
			switch ir.Kind {
			case proto.KOk:
				if ir.Errno != 0 || ir.Count > uint32(len(it.req.Data)) {
					valid = false
				}
			case proto.KErr:
				if ir.Errno == 0 || ir.Count != 0 {
					valid = false
				}
			}
			if !valid {
				break
			}
			seen[ir.ID] = true
		}
	}
	if !valid {
		c.sessionErr = errors.New("rsbx: filesystem session terminated after invalid batch response")
		var affected []*batchRun
		if b != nil {
			delete(c.batches, b.frameID)
			if c.batch == b {
				c.batch = nil
			}
			b.resolved = true
			b.outcome = "invalid_reply"
			affected = append(affected, b)
		} else {
			for id, ob := range c.batches {
				if ob.conn == conn && ob.gen == gen {
					delete(c.batches, id)
					if c.batch == ob {
						c.batch = nil
					}
					if !ob.resolved {
						ob.resolved = true
						ob.outcome = "invalid_reply"
						affected = append(affected, ob)
					}
				}
			}
		}
		c.mu.Unlock()
		c.dropConn(conn, gen, errors.New("rsbx: invalid batch response"))
		for _, ob := range affected {
			ob.abortRun()
		}
		return
	}
	for _, ir := range resp.Items {
		it := expected[ir.ID]
		ch := c.pending[it.id]
		delete(c.pending, it.id)
		if ir.Epoch < c.epoch {
			ir.Volatile = true
		}
		if ch != nil {
			ch <- fxResult{resp: ir}
		}
	}
	delete(c.batches, b.frameID)
	if c.batch == b {
		c.batch = nil
	}
	b.resolved = true
	b.outcome = "reply"
	c.mu.Unlock()
	b.markResp()
}

func (c *FS) invalidateConnBatches(conn net.Conn, gen uint64, cause error) {
	c.mu.Lock()
	if c.conn != conn || c.gen != gen {
		c.mu.Unlock()
		return
	}
	c.sessionErr = errors.New("rsbx: filesystem session terminated after invalid batch response")
	var bs []*batchRun
	for id, b := range c.batches {
		if b.conn == conn && b.gen == gen {
			delete(c.batches, id)
			b.resolved = true
			b.outcome = "invalid_reply"
			bs = append(bs, b)
		}
	}
	if c.batch != nil && c.batch.conn == conn && c.batch.gen == gen {
		b := c.batch
		c.batch = nil
		if !b.resolved {
			b.resolved = true
			b.outcome = "invalid_reply"
		}
		bs = append(bs, b)
	}
	c.mu.Unlock()
	c.dropConn(conn, gen, cause)
	for _, b := range bs {
		b.abortRun()
	}
}

// ensure proto stays referenced when this file is compiled alone.
var _ = proto.KOk
