package daemon

import (
	"net"
	"sync"
	"syscall"
	"time"

	"rsbx/internal/fsremote"
	"rsbx/internal/proto"
)

// serveFS answers filesystem requests on a dedicated connection. Each
// connection gets its own fsremote.Server: it owns the descriptor table and
// the kernel locks, so one connection's failure must not leak either across
// clients.
//
// The connection reader never handles a request inline. A blocking lock wait
// (FxSetlkw) must be cancellable, which is only possible if the reader keeps
// accepting frames (and the final Close) instead of being stuck inside one
// Handle. Requests are dispatched to goroutines and reply frames serialized
// under a mutex, since the server is concurrency safe but a connection is not.
//
// A connection may open with TSession to name the session it belongs to. The
// daemon then announces that session's command starts on this connection, so a
// view stops answering from results a command it ran may have invalidated. A
// connection without the frame answers for itself, as before.
func (s *Server) serveFS(c net.Conn, first proto.Frame) {
	fs := fsremote.NewServer()
	var wg sync.WaitGroup
	var wmu sync.Mutex
	writeFrame := func(typ byte, p []byte) bool {
		wmu.Lock()
		defer wmu.Unlock()
		return proto.WriteFrame(c, typ, p) == nil
	}
	// A read reply's bytes are written from the buffer that filled them, under
	// the same lock that orders every other reply on this connection.
	writeResp := func(resp *proto.FxResp) bool {
		wmu.Lock()
		defer wmu.Unlock()
		return proto.WriteFxResp(c, resp) == nil
	}
	write := func(resp *proto.FxResp) bool {
		if resp.Release != nil {
			defer resp.Release()
		}
		return writeResp(resp)
	}
	dispatch := func(req *proto.FxReq) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// A failed reply write means the client is gone: close the
			// connection so the reader unblocks and fs.Close() below cancels
			// any pending waiting operations. Closing an already closed
			// net.Conn is a harmless no-op.
			if !write(fs.Handle(req)) {
				c.Close()
			}
		}()
	}

	f := first
	var token string
	var sess *session
	if f.Type == proto.TSession {
		tok, err := proto.DecodeSessionPayload(f.Payload)
		if err != nil || tok == "" {
			return
		}
		token = tok
		sess = s.sessions.acquire(token)
		fs.UseSession(sess)
	}
	var sub *sessionSub
	var watcher *fsWatcher
	defer func() {
		// Expire any pending watcher frame write so Stop cannot block on a peer
		// that is still connected but no longer reading.
		_ = c.SetWriteDeadline(time.Now())
		if watcher != nil {
			watcher.Stop()
		}
	}()
	if sess != nil {
		// The subscription write shares the reply mutex, so an announcement and
		// the replies around it keep their order on this connection.
		sub = sess.subscribe(func(epoch uint64, names []string) bool {
			return writeFrame(proto.TInvalidate, proto.InvalidatePayload(epoch, names))
		})
		defer sess.unsubscribe(sub)
		defer s.sessions.release(token, sess)
		// Adopt the session's current epoch before serving: a reconnected view
		// starts from the session's state, not from zero.
		if !writeFrame(proto.TInvalidate, proto.InvalidatePayload(sess.currentEpoch(), nil)) {
			fs.Close()
			wg.Wait()
			return
		}
		var err error
		f, err = proto.ReadFrame(c)
		if err != nil {
			fs.Close()
			wg.Wait()
			return
		}
	}
	for {
		switch f.Type {
		case proto.TCap:
			if _, err := proto.DecodeCap(f.Payload); err == nil {
				if !writeFrame(proto.TCapAck, proto.CapPayload(proto.CapWriteBatch)) {
					goto done
				}
			}
		case proto.TFxReq:
			req, err := proto.DecodeFxReq(f.Payload)
			if err != nil {
				goto done
			}
			dispatch(req)
		case proto.TBatchReq:
			batch, err := proto.DecodeBatchReq(f.Payload)
			if err != nil {
				goto done
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp := &proto.BatchResp{ID: batch.ID}
				for i, item := range batch.Items {
					if s.batchBeforeItemHook != nil {
						s.batchBeforeItemHook(i, item)
					}
					var itemResp *proto.FxResp
					if item.Op != proto.FxPwrite {
						itemResp = &proto.FxResp{ID: item.ID, Kind: proto.KErr, Err: "batch item is not a write", Errno: uint32(syscall.EINVAL)}
					} else {
						actual, found, readable := fs.ActualHandlePath(item.Handle)
						if found && (item.Path == "" || !readable || actual != item.Path) {
							itemResp = &proto.FxResp{ID: item.ID, Kind: proto.KErr, Err: "batch write target is not confirmed", Errno: uint32(syscall.EACCES)}
						} else {
							itemResp = fs.Handle(item)
						}
					}
					if itemResp.Release != nil {
						itemResp.Release()
					}
					resp.Items = append(resp.Items, itemResp)
				}
				if !writeFrame(proto.TBatchResp, resp.Encode()) {
					c.Close()
				}
			}()
		case proto.TWatch:
			targets, err := proto.DecodeWatch(f.Payload)
			if err == nil {
				if watcher != nil {
					watcher.Stop()
					watcher = nil
				}
				if len(targets) > 0 {
					watcher = startFSWatcher(targets,
						func(names []string) bool {
							return writeFrame(proto.TWatchEvent, proto.WatchEventPayload(proto.WatchInvalidate, names))
						},
						func(reason string) {
							writeFrame(proto.TWatchEvent, proto.WatchEventPayload(proto.WatchFailure, []string{reason}))
						})
				}
			}
		}
		var err2 error
		f, err2 = proto.ReadFrame(c)
		if err2 != nil {
			break
		}
	}
done:
	// The connection is gone: cancel waiting operations (which unblocks any
	// FxSetlkw handlers) and wait for in-flight handlers to settle so locks and
	// descriptors are not torn down under them.
	fs.Close()
	wg.Wait()
}
