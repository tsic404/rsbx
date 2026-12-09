package rpc

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"rsbx/internal/fsremote"
	"rsbx/internal/proto"
)

// covRPCPattern is deterministic file content: a body larger than MaxIO has
// been corrupt if any chunk boundary drops or repeats a byte.
func covRPCPattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*31 + 7)
	}
	return b
}

// covRPCDaemon serves filesystem connections over a real unix socket, so every
// exchange here also exercises the client's own dial path.
type covRPCDaemon struct {
	socket string
	mu     sync.Mutex
	tokens []string
	ops    []proto.FxReq
}

func covRPCStartDaemon(t *testing.T) *covRPCDaemon {
	t.Helper()
	dir, err := os.MkdirTemp("", "rsbx-rpc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	d := &covRPCDaemon{socket: filepath.Join(dir, "daemon.sock")}
	ln, err := net.Listen("unix", d.socket)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				d.serve(conn)
			}()
		}
	}()
	// Cleanups run last-registered-first: closing the listener makes Accept
	// return, and only then can the group be joined.
	t.Cleanup(wg.Wait)
	t.Cleanup(func() { ln.Close() })
	return d
}

func (d *covRPCDaemon) serve(conn net.Conn) {
	defer conn.Close()
	fs := fsremote.NewServer()
	defer fs.Close()
	for {
		f, err := proto.ReadFrame(conn)
		if err != nil {
			return
		}
		switch f.Type {
		case proto.TSession:
			token, err := proto.DecodeSessionPayload(f.Payload)
			if err != nil {
				return
			}
			d.mu.Lock()
			d.tokens = append(d.tokens, token)
			d.mu.Unlock()
		case proto.TFxReq:
			req, err := proto.DecodeFxReq(f.Payload)
			if err != nil {
				return
			}
			d.mu.Lock()
			d.ops = append(d.ops, *req)
			d.mu.Unlock()
			resp := fs.Handle(req)
			werr := proto.WriteFxResp(conn, resp)
			if resp.Release != nil {
				resp.Release()
			}
			if werr != nil {
				return
			}
		default:
			return
		}
	}
}

func (d *covRPCDaemon) target() Target { return Target{Socket: d.socket} }

func (d *covRPCDaemon) sessions() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.tokens...)
}

// covRPCLog records the requests a scripted daemon received.
type covRPCLog struct {
	mu   sync.Mutex
	reqs []proto.FxReq
}

func (l *covRPCLog) add(req *proto.FxReq) {
	l.mu.Lock()
	l.reqs = append(l.reqs, *req)
	l.mu.Unlock()
}

func (l *covRPCLog) snapshot() []proto.FxReq {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]proto.FxReq(nil), l.reqs...)
}

func (l *covRPCLog) ops() []byte {
	var out []byte
	for _, req := range l.snapshot() {
		out = append(out, req.Op)
	}
	return out
}

// covRPCStartFake runs a scripted daemon over a pipe. answer produces the reply
// for one request; a nil reply leaves the request unanswered.
func covRPCStartFake(t *testing.T, answer func(*proto.FxReq) *proto.FxResp) (*FS, *covRPCLog) {
	t.Helper()
	log := &covRPCLog{}
	fs := covRPCStartRaw(t, func(conn net.Conn) {
		for {
			f, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			if f.Type != proto.TFxReq {
				return
			}
			req, err := proto.DecodeFxReq(f.Payload)
			if err != nil {
				return
			}
			log.add(req)
			resp := answer(req)
			if resp == nil {
				return
			}
			resp.ID = req.ID
			if proto.WriteFrame(conn, proto.TFxResp, resp.Encode()) != nil {
				return
			}
		}
	})
	return fs, log
}

// covRPCStartRaw hands the connection to serve, which speaks the protocol
// itself. The FS dials the other end of the pipe.
func covRPCStartRaw(t *testing.T, serve func(net.Conn)) *FS {
	t.Helper()
	client, server := net.Pipe()
	fs := NewFS(Target{})
	fs.dial = func(context.Context) (net.Conn, error) { return client, nil }
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer server.Close()
		serve(server)
	}()
	t.Cleanup(func() {
		fs.Close()
		wg.Wait()
	})
	return fs
}

func covRPCReply(kind byte, handle uint64) *proto.FxResp {
	return &proto.FxResp{Kind: kind, Handle: handle}
}

// A whole file round-trips through the real protocol in chunks: the body, the
// attributes a stat returns, replacement writes with no data, and the daemon's
// not-found answer all come from the same handle protocol a mounted sandbox
// uses.
func TestFSFileOperationsOverSocket__RoundTripBodyAndAttrs(t *testing.T) {
	d := covRPCStartDaemon(t)
	fs := NewFS(d.target())
	t.Cleanup(func() { fs.Close() })

	dir := t.TempDir()
	body := covRPCPattern(2*proto.MaxIO + 123)
	src := filepath.Join(dir, "src.bin")
	if err := os.WriteFile(src, body, 0o644); err != nil {
		t.Fatal(err)
	}

	got, attr, err := fs.ReadFile(src)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("ReadFile returned %d bytes that differ from the %d-byte file", len(got), len(body))
	}
	if attr.Size != uint64(len(body)) {
		t.Fatalf("ReadFile attr.Size = %d, want %d", attr.Size, len(body))
	}
	if attr.Mode&proto.SIFREG != proto.SIFREG {
		t.Fatalf("ReadFile attr.Mode = %#o, want a regular file", attr.Mode)
	}

	st, err := fs.Stat(src)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if st.Size != uint64(len(body)) || st.Ino != attr.Ino {
		t.Fatalf("Stat = %+v, want the same inode and size as ReadFile reported", st)
	}

	dst := filepath.Join(dir, "dst.bin")
	if err := fs.WriteFile(dst, body); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	written, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(written, body) {
		t.Fatalf("WriteFile wrote %d bytes that differ from the %d-byte input", len(written), len(body))
	}

	empty := filepath.Join(dir, "empty.bin")
	if err := fs.WriteFile(empty, nil); err != nil {
		t.Fatalf("WriteFile with no data: %v", err)
	}
	if fi, err := os.Stat(empty); err != nil || fi.Size() != 0 {
		t.Fatalf("empty write produced size %v (err %v), want an empty file", fi, err)
	}

	missing := filepath.Join(dir, "absent")
	if _, _, err := fs.ReadFile(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadFile of a missing path = %v, want not-exist", err)
	}
	if _, err := fs.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Stat of a missing path = %v, want not-exist", err)
	}
}

func TestFSReadFileEmptyFile__ReturnsEmptyBody(t *testing.T) {
	d := covRPCStartDaemon(t)
	fs := NewFS(d.target())
	t.Cleanup(func() { fs.Close() })

	p := filepath.Join(t.TempDir(), "zero")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	body, attr, err := fs.ReadFile(p)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if len(body) != 0 || attr.Size != 0 {
		t.Fatalf("an empty file read as (%d bytes, size %d)", len(body), attr.Size)
	}
}

// The debug hook exists so a caller can assert which daemon operations a path
// caused. Handle-only operations carry no path, so the hook must report the
// path their handle was opened for, and must stop tracking a handle once it is
// closed.
func TestFSDebugHook__AttributesHandleRequestsToTheirPath(t *testing.T) {
	d := covRPCStartDaemon(t)
	fs := NewFS(d.target())
	t.Cleanup(func() { fs.Close() })

	var logged []proto.FxReq
	fs.SetDebug(func(req proto.FxReq) { logged = append(logged, req) })
	p := filepath.Join(t.TempDir(), "hooked")
	if err := os.WriteFile(p, []byte("hooked-body"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := fs.ReadFile(p); err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	wantOps := []byte{proto.FxOpen, proto.FxFstat, proto.FxPread, proto.FxClose}
	if len(logged) != len(wantOps) {
		t.Fatalf("hook reported ops %v, want %v", logged, wantOps)
	}
	for i, op := range wantOps {
		if logged[i].Op != op {
			t.Fatalf("hook op %d = %d, want %d", i, logged[i].Op, op)
		}
		if op == proto.FxClose {
			continue
		}
		if logged[i].Path != p {
			t.Fatalf("hook op %d reported path %q, want %q", i, logged[i].Path, p)
		}
	}
	fs.mu.Lock()
	handles := len(fs.debugHandles)
	fs.mu.Unlock()
	if handles != 0 {
		t.Fatalf("%d handles stayed tracked after close", handles)
	}

	logged = nil
	if err := fs.WriteFile(p, covRPCPattern(proto.MaxIO+9)); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	var pwrites int
	for _, req := range logged {
		if req.Op == proto.FxPwrite {
			pwrites++
			if req.Path != p {
				t.Fatalf("pwrite reported path %q, want %q", req.Path, p)
			}
		}
	}
	if pwrites < 2 {
		t.Fatalf("hook reported %d chunked writes, want at least two", pwrites)
	}

	// With no hook installed the request path must not panic or track handles.
	fs.SetDebug(nil)
	if _, _, err := fs.ReadFile(p); err != nil {
		t.Fatalf("ReadFile without a debug hook: %v", err)
	}
	fs.debugNote(&proto.FxReq{Op: proto.FxOpen}, nil)
	fs.debugNote(&proto.FxReq{Op: proto.FxOpen}, &proto.FxResp{Kind: proto.KHandle, Handle: 1})
	fs.mu.Lock()
	handles = len(fs.debugHandles)
	fs.mu.Unlock()
	if handles != 0 {
		t.Fatalf("a reply was tracked with no debug hook installed")
	}
}

// A command of the session changes the tree behind the view's back. The daemon
// announces the new epoch before the command runs, so a reply the view already
// asked for arrives stamped with an older one and must not be retained; the
// names the announcement carries are the ones the view drops.
func TestFSInvalidateAnnouncements__AdoptEpochAndMarkOlderReplyVolatile(t *testing.T) {
	var forgotten [][]string
	fs := covRPCStartRaw(t, func(conn net.Conn) {
		f, err := proto.ReadFrame(conn)
		if err != nil {
			return
		}
		req, err := proto.DecodeFxReq(f.Payload)
		if err != nil {
			return
		}
		// A malformed announcement is a peer bug, not a reason to fail the
		// request it precedes.
		proto.WriteFrame(conn, proto.TInvalidate, []byte{0x01, 0x02})
		proto.WriteFrame(conn, proto.TInvalidate, proto.InvalidatePayload(4, []string{"/forgotten"}))
		// An epoch-only announcement moves the epoch and forgets nothing.
		proto.WriteFrame(conn, proto.TInvalidate, proto.InvalidatePayload(9, nil))
		reply := &proto.FxResp{ID: req.ID, Kind: proto.KNone, Epoch: 8}
		proto.WriteFrame(conn, proto.TFxResp, reply.Encode())
		// Hold the connection open: closing it would reset the adopted epoch
		// while the reply is still being judged.
		io.Copy(io.Discard, conn)
	})
	fs.OnForget(func(names []string) { forgotten = append(forgotten, names) })

	resp, err := fs.Do(&proto.FxReq{Op: proto.FxOpen, Path: "/check"})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if !resp.Volatile {
		t.Fatal("a reply from an epoch older than the adopted one was retainable")
	}
	fs.mu.Lock()
	epoch := fs.epoch
	fs.mu.Unlock()
	if epoch != 9 {
		t.Fatalf("adopted epoch = %d, want 9", epoch)
	}
	if len(forgotten) != 1 || len(forgotten[0]) != 1 || forgotten[0][0] != "/forgotten" {
		t.Fatalf("forget callbacks = %v, want the announced name exactly once", forgotten)
	}

	// A reply produced under the adopted epoch is retained as usual.
	fs2 := covRPCStartRaw(t, func(conn net.Conn) {
		f, err := proto.ReadFrame(conn)
		if err != nil {
			return
		}
		req, err := proto.DecodeFxReq(f.Payload)
		if err != nil {
			return
		}
		reply := &proto.FxResp{ID: req.ID, Kind: proto.KOk, Epoch: 9}
		proto.WriteFrame(conn, proto.TFxResp, reply.Encode())
		io.Copy(io.Discard, conn)
	})
	fs2.adoptEpoch(9, nil)
	reply, err := fs2.Do(&proto.FxReq{Op: proto.FxStat, Path: "/kept"})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if reply.Volatile {
		t.Fatal("a reply from the adopted epoch was marked volatile")
	}
}

func TestFSErrnoReplies__PreserveErrorIdentity(t *testing.T) {
	for _, tc := range []struct {
		name string
		resp *proto.FxResp
		want syscall.Errno
	}{
		{"daemon text", &proto.FxResp{Kind: proto.KErr, Err: "no space left on device"}, syscall.ENOSPC},
		{"numeric errno wins", &proto.FxResp{Kind: proto.KErr, Errno: uint32(syscall.ENOSPC), Err: "detail text"}, syscall.ENOSPC},
		{"unknown text", &proto.FxResp{Kind: proto.KErr, Err: "the daemon said no"}, syscall.EIO},
		{"no detail", &proto.FxResp{Kind: proto.KErr}, syscall.EIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs, log := covRPCStartFake(t, func(req *proto.FxReq) *proto.FxResp {
				resp := *tc.resp
				resp.ID = req.ID
				return &resp
			})
			resp, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/x"})
			if !errors.Is(err, tc.want) {
				t.Fatalf("Do error = %v, want %v", err, tc.want)
			}
			if resp == nil || resp.Kind != proto.KErr {
				t.Fatalf("failed request returned reply %+v, want the daemon's error reply", resp)
			}
			if got := len(log.snapshot()); got != 1 {
				t.Fatalf("daemon saw %d requests, want 1", got)
			}
		})
	}
}

// The daemon's error text is a human detail, never a value to parse, but the
// client still maps the standard syscall messages back to an identity so a
// caller's errors.Is keeps working.
func TestErrnoOf__MapsDaemonMessagesToErrnos(t *testing.T) {
	for _, errno := range []syscall.Errno{
		syscall.EPERM, syscall.ENOENT, syscall.EACCES, syscall.EEXIST,
		syscall.ENOTDIR, syscall.EISDIR, syscall.EINVAL, syscall.ENOSPC,
		syscall.EROFS, syscall.ENAMETOOLONG, syscall.ENOTEMPTY, syscall.EBUSY,
		syscall.EXDEV, syscall.EIO,
	} {
		if got := errnoOf(errno.Error()); got != errno {
			t.Errorf("errnoOf(%q) = %v, want %v", errno.Error(), got, errno)
		}
	}
	for _, text := range []string{"", "not an errno", "shell: command not found"} {
		if got := errnoOf(text); got != syscall.EIO {
			t.Errorf("errnoOf(%q) = %v, want EIO", text, got)
		}
	}
}

// An open that finds nothing, or answers with something other than a handle,
// must not be read as a file body. A missing name is not-exist; a malformed
// answer is an I/O error.
func TestFSReadFileNonHandleReplies__ReportMissingOrIO(t *testing.T) {
	cases := []struct {
		name   string
		kind   byte
		handle uint64
		want   error
	}{
		{"missing name", proto.KNone, 0, os.ErrNotExist},
		{"stat reply", proto.KStat, 0, syscall.EIO},
		{"zero handle", proto.KHandle, 0, syscall.EIO},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs, _ := covRPCStartFake(t, func(req *proto.FxReq) *proto.FxResp {
				return covRPCReply(tc.kind, tc.handle)
			})
			if _, _, err := fs.ReadFile("/name"); !errors.Is(err, tc.want) {
				t.Fatalf("ReadFile error = %v, want %v", err, tc.want)
			}
			fs2, _ := covRPCStartFake(t, func(req *proto.FxReq) *proto.FxResp {
				return covRPCReply(tc.kind, tc.handle)
			})
			if _, err := fs2.Stat("/name"); !errors.Is(err, tc.want) {
				t.Fatalf("Stat error = %v, want %v", err, tc.want)
			}
			fs3, _ := covRPCStartFake(t, func(req *proto.FxReq) *proto.FxResp {
				return covRPCReply(tc.kind, tc.handle)
			})
			if err := fs3.WriteFile("/name", []byte("body")); !errors.Is(err, syscall.EIO) {
				t.Fatalf("WriteFile error = %v, want EIO", err)
			}
		})
	}
}

// A pread reply may carry more bytes than it reports as read; only Count
// belongs to the file. A zero Count is not a zero-length read.
func TestFSReadFilePreadReply__ReturnsOnlyReportedBytes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		count uint32
		want  string
	}{
		{"counted bytes", 3, "abc"},
		{"uncounted bytes", 0, "abcdef"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var closedHandle uint64
			fs := covRPCStartRaw(t, func(conn net.Conn) {
				for {
					f, err := proto.ReadFrame(conn)
					if err != nil {
						return
					}
					req, err := proto.DecodeFxReq(f.Payload)
					if err != nil {
						return
					}
					var resp *proto.FxResp
					switch req.Op {
					case proto.FxOpen:
						resp = covRPCReply(proto.KHandle, 7)
					case proto.FxFstat:
						resp = &proto.FxResp{Kind: proto.KStat, Attr: proto.Attr{Size: 100}}
					case proto.FxPread:
						resp = &proto.FxResp{Kind: proto.KData, Handle: 7, Data: []byte("abcdef"), Count: tc.count}
					case proto.FxClose:
						closedHandle = req.Handle
						resp = covRPCReply(proto.KOk, 0)
					default:
						return
					}
					resp.ID = req.ID
					if proto.WriteFrame(conn, proto.TFxResp, resp.Encode()) != nil {
						return
					}
				}
			})
			body, attr, err := fs.ReadFile("/body")
			if err != nil {
				t.Fatalf("ReadFile: %v", err)
			}
			if string(body) != tc.want {
				t.Fatalf("ReadFile = %q, want %q", body, tc.want)
			}
			if attr.Size != 100 {
				t.Fatalf("attr.Size = %d, want 100", attr.Size)
			}
			if closedHandle != 7 {
				t.Fatalf("closed handle = %d, want the opened handle 7", closedHandle)
			}
		})
	}
}

// A failed metadata read fails the file fetch with that errno, and the handle
// is still closed: a failed call must not leak a descriptor on the daemon.
func TestFSReadFileFstatFailure__ReturnsErrorAndStillClosesHandle(t *testing.T) {
	var closedHandle uint64
	fs := covRPCStartRaw(t, func(conn net.Conn) {
		for {
			f, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			req, err := proto.DecodeFxReq(f.Payload)
			if err != nil {
				return
			}
			var resp *proto.FxResp
			switch req.Op {
			case proto.FxOpen:
				resp = covRPCReply(proto.KHandle, 11)
			case proto.FxFstat:
				resp = &proto.FxResp{Kind: proto.KErr, Errno: uint32(syscall.ENOSPC), Err: "fstat detail"}
			case proto.FxClose:
				closedHandle = req.Handle
				resp = covRPCReply(proto.KOk, 0)
			default:
				return
			}
			resp.ID = req.ID
			if proto.WriteFrame(conn, proto.TFxResp, resp.Encode()) != nil {
				return
			}
		}
	})
	if _, _, err := fs.ReadFile("/body"); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("ReadFile error = %v, want ENOSPC", err)
	}
	if closedHandle != 11 {
		t.Fatalf("closed handle = %d, want 11", closedHandle)
	}
}

// A failed write stops the transfer at that chunk, reports its errno, and
// still releases the handle.
func TestFSWriteFilePwriteFailure__ReturnsErrorAndStillClosesHandle(t *testing.T) {
	var closedHandle uint64
	var pwrites int
	fs := covRPCStartRaw(t, func(conn net.Conn) {
		for {
			f, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			req, err := proto.DecodeFxReq(f.Payload)
			if err != nil {
				return
			}
			var resp *proto.FxResp
			switch req.Op {
			case proto.FxOpen:
				resp = covRPCReply(proto.KHandle, 12)
			case proto.FxPwrite:
				pwrites++
				resp = &proto.FxResp{Kind: proto.KErr, Errno: uint32(syscall.EIO), Err: "write detail"}
			case proto.FxClose:
				closedHandle = req.Handle
				resp = covRPCReply(proto.KOk, 0)
			default:
				return
			}
			resp.ID = req.ID
			if proto.WriteFrame(conn, proto.TFxResp, resp.Encode()) != nil {
				return
			}
		}
	})
	if err := fs.WriteFile("/body", covRPCPattern(2*proto.MaxIO)); !errors.Is(err, syscall.EIO) {
		t.Fatalf("WriteFile error = %v, want EIO", err)
	}
	if pwrites != 1 {
		t.Fatalf("daemon saw %d writes after the first failed, want 1", pwrites)
	}
	if closedHandle != 12 {
		t.Fatalf("closed handle = %d, want 12", closedHandle)
	}
}

// A body larger than one reply is written as consecutive chunks at increasing
// offsets; reassembling them by offset must reproduce the input exactly.
func TestFSWriteFileChunks__WriteEachPartAtItsOffset(t *testing.T) {
	data := covRPCPattern(2*proto.MaxIO + 11)
	var got bytes.Buffer
	var offsets []int64
	fs := covRPCStartRaw(t, func(conn net.Conn) {
		for {
			f, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			req, err := proto.DecodeFxReq(f.Payload)
			if err != nil {
				return
			}
			var resp *proto.FxResp
			switch req.Op {
			case proto.FxOpen:
				resp = covRPCReply(proto.KHandle, 13)
			case proto.FxPwrite:
				offsets = append(offsets, req.Offset)
				if req.Offset != int64(got.Len()) {
					return
				}
				got.Write(req.Data)
				resp = &proto.FxResp{Kind: proto.KOk, Count: uint32(len(req.Data))}
			case proto.FxClose:
				resp = covRPCReply(proto.KOk, 0)
			default:
				return
			}
			resp.ID = req.ID
			if proto.WriteFrame(conn, proto.TFxResp, resp.Encode()) != nil {
				return
			}
		}
	})
	if err := fs.WriteFile("/body", data); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if !bytes.Equal(got.Bytes(), data) {
		t.Fatalf("daemon reassembled %d bytes, want the %d-byte input", got.Len(), len(data))
	}
	if len(offsets) != 3 || offsets[0] != 0 || offsets[1] != proto.MaxIO || offsets[2] != 2*proto.MaxIO {
		t.Fatalf("write offsets = %v, want 0, MaxIO, 2*MaxIO", offsets)
	}
}

// A session token must reach the daemon before the first request on the
// connection: the daemon uses it to announce that session's command starts, and
// a request that arrives first would be answered without that context.
func TestFSRegisterSession__SendsSessionFrameBeforeFirstRequest(t *testing.T) {
	d := covRPCStartDaemon(t)
	fs := NewFS(d.target())
	t.Cleanup(func() { fs.Close() })
	fs.SetSession("session-token")

	if _, err := fs.Stat(t.TempDir()); err != nil {
		t.Fatalf("Stat: %v", err)
	}
	tokens := d.sessions()
	if len(tokens) != 1 || tokens[0] != "session-token" {
		t.Fatalf("daemon saw session tokens %v, want [session-token]", tokens)
	}
	if ops := d.ops; len(ops) == 0 || ops[0].Op != proto.FxOpen {
		t.Fatalf("daemon ops = %v, want the request after the session frame", ops)
	}
}

type covRPCRefusingConn struct {
	mu     sync.Mutex
	closed bool
}

func (c *covRPCRefusingConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *covRPCRefusingConn) Write([]byte) (int, error) {
	return 0, errors.New("session frame refused")
}
func (c *covRPCRefusingConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return nil
}
func (c *covRPCRefusingConn) LocalAddr() net.Addr              { return nil }
func (c *covRPCRefusingConn) RemoteAddr() net.Addr             { return nil }
func (c *covRPCRefusingConn) SetDeadline(time.Time) error      { return nil }
func (c *covRPCRefusingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *covRPCRefusingConn) SetWriteDeadline(time.Time) error { return nil }

// If the session frame cannot be written, the connection never becomes usable:
// the first request fails naming the session setup, and the transport is closed
// rather than left half-registered.
func TestFSRegisterSessionWriteFailure__ReportsOpenSessionError(t *testing.T) {
	conn := &covRPCRefusingConn{}
	fs := NewFS(Target{})
	fs.dial = func(context.Context) (net.Conn, error) { return conn, nil }
	t.Cleanup(func() { fs.Close() })
	fs.SetSession("token")

	_, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/"})
	if err == nil {
		t.Fatal("a refused session frame produced a usable connection")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("open session connection")) {
		t.Fatalf("error = %v, want it to name the session connection", err)
	}
	conn.mu.Lock()
	closed := conn.closed
	conn.mu.Unlock()
	if !closed {
		t.Fatal("the refused transport was left open")
	}
}

// An unreachable daemon fails the request with the dial cause, not a bare
// "connection lost".
func TestFSRegisterDialFailure__WrapsConnectCause(t *testing.T) {
	fs := NewFS(Target{Socket: filepath.Join(t.TempDir(), "absent.sock")})
	t.Cleanup(func() { fs.Close() })
	_, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/"})
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("connect to daemon")) {
		t.Fatalf("Do = %v, want a connect failure", err)
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("error = %v, want it to carry the missing-socket cause", err)
	}
}

// A canceled session context fails a pending request promptly and stops a later
// one from being written at all.
func TestFSDoWithCanceledContext__ReturnsNetErrClosed(t *testing.T) {
	t.Run("while a reply is pending", func(t *testing.T) {
		seen := make(chan struct{})
		fs := covRPCStartRaw(t, func(conn net.Conn) {
			if _, err := proto.ReadFrame(conn); err != nil {
				return
			}
			close(seen)
			// Keep the connection open without answering.
			io.Copy(io.Discard, conn)
		})
		result := make(chan error, 1)
		go func() {
			_, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/pending"})
			result <- err
		}()
		<-seen
		fs.cancel()
		if err := awaitRPC(t, result); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("canceled request = %v, want net.ErrClosed", err)
		}
	})

	t.Run("before the next write", func(t *testing.T) {
		fs, log := covRPCStartFake(t, func(req *proto.FxReq) *proto.FxResp {
			return &proto.FxResp{Kind: proto.KOk}
		})
		if _, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/first"}); err != nil {
			t.Fatalf("first Do: %v", err)
		}
		fs.cancel()
		if _, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/second"}); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Do after cancel = %v, want net.ErrClosed", err)
		}
		if got := log.ops(); len(got) != 1 {
			t.Fatalf("daemon saw ops %v, want only the first request", got)
		}
	})
}

// Frames that are neither a filesystem reply nor a decodable announcement are
// skipped, not mistaken for the reply that follows.
func TestFSReadLoopUnrelatedFrames__IgnoredBeforeReply(t *testing.T) {
	fs := covRPCStartRaw(t, func(conn net.Conn) {
		f, err := proto.ReadFrame(conn)
		if err != nil {
			return
		}
		req, err := proto.DecodeFxReq(f.Payload)
		if err != nil {
			return
		}
		proto.WriteFrame(conn, proto.TStdout, []byte("not a reply"))
		proto.WriteFrame(conn, proto.TReady, nil)
		proto.WriteFrame(conn, proto.TFxResp, []byte{0xff})
		resp := &proto.FxResp{ID: req.ID, Kind: proto.KStat, Attr: proto.Attr{Size: 5}}
		proto.WriteFrame(conn, proto.TFxResp, resp.Encode())
	})
	resp, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/noise"})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if resp.Kind != proto.KStat || resp.Attr.Size != 5 {
		t.Fatalf("reply = %+v, want the stat reply after the ignored frames", resp)
	}
}

// A network transport without authenticated TLS is a configuration mistake, not
// an unauthenticated connection.
func TestDialContextNetworkAddressWithoutTLS__Refuses(t *testing.T) {
	_, err := Target{Address: "127.0.0.1:1"}.DialContext(context.Background())
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("authenticated TLS")) {
		t.Fatalf("DialContext = %v, want a TLS refusal", err)
	}
}

// A stdio transport has no addresses; its read half can be closed while the
// write half keeps working.
func TestStdioConnAddresses__ReportNilAndCloseRead(t *testing.T) {
	r, rPeer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	w, wPeer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rPeer.Close(); w.Close() })
	s := &stdioConn{r: r, w: wPeer, done: make(chan struct{})}
	if s.LocalAddr() != nil || s.RemoteAddr() != nil {
		t.Fatalf("stdio addresses = (%v, %v), want nil", s.LocalAddr(), s.RemoteAddr())
	}
	if err := s.CloseRead(); err != nil {
		t.Fatalf("CloseRead: %v", err)
	}
	if _, err := r.Read(make([]byte, 1)); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("read after CloseRead = %v, want closed", err)
	}
	if _, err := s.Write([]byte("still-open")); err != nil {
		t.Fatalf("write after CloseRead: %v", err)
	}
	buf := make([]byte, len("still-open"))
	if _, err := io.ReadFull(w, buf); err != nil || string(buf) != "still-open" {
		t.Fatalf("peer read = (%q, %v)", buf, err)
	}
}

// A command transport that cannot be started fails the dial with the start
// error and leaves no pipe behind.
func TestDialContextCommandStartFailure__ReturnsStartError(t *testing.T) {
	_, err := Target{Command: []string{filepath.Join(t.TempDir(), "no-such-daemon")}}.DialContext(context.Background())
	if err == nil {
		t.Fatal("a transport that could not start reported a connection")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("error = %v, want the start cause", err)
	}
}

// Stat's attribute read can fail after the open succeeded; the handle is still
// released and the failure carries its errno.
func TestFSStatFstatFailure__ReturnsErrorAndClosesHandle(t *testing.T) {
	var closedHandle uint64
	fs := covRPCStartRaw(t, func(conn net.Conn) {
		for {
			f, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			req, err := proto.DecodeFxReq(f.Payload)
			if err != nil {
				return
			}
			var resp *proto.FxResp
			switch req.Op {
			case proto.FxOpen:
				resp = covRPCReply(proto.KHandle, 21)
			case proto.FxFstat:
				resp = &proto.FxResp{Kind: proto.KErr, Errno: uint32(syscall.EACCES), Err: "stat detail"}
			case proto.FxClose:
				closedHandle = req.Handle
				resp = covRPCReply(proto.KOk, 0)
			default:
				return
			}
			resp.ID = req.ID
			if proto.WriteFrame(conn, proto.TFxResp, resp.Encode()) != nil {
				return
			}
		}
	})
	if _, err := fs.Stat("/name"); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("Stat error = %v, want EACCES", err)
	}
	if closedHandle != 21 {
		t.Fatalf("closed handle = %d, want 21", closedHandle)
	}
}

// covRPCUnresponsiveConn fails writes while its reads stay blocked: the peer
// sent nothing readable, so there is no cause to report and the write symptom
// is the only fact available.
type covRPCUnresponsiveConn struct {
	writeErr error
	closed   chan struct{}
	once     sync.Once
}

func (c *covRPCUnresponsiveConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, io.EOF
}
func (c *covRPCUnresponsiveConn) Write([]byte) (int, error) { return 0, c.writeErr }
func (c *covRPCUnresponsiveConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}
func (c *covRPCUnresponsiveConn) LocalAddr() net.Addr              { return nil }
func (c *covRPCUnresponsiveConn) RemoteAddr() net.Addr             { return nil }
func (c *covRPCUnresponsiveConn) SetDeadline(time.Time) error      { return nil }
func (c *covRPCUnresponsiveConn) SetReadDeadline(time.Time) error  { return nil }
func (c *covRPCUnresponsiveConn) SetWriteDeadline(time.Time) error { return nil }

// A write failure with no readable reason reports the connection as lost and
// names the write symptom; waiting briefly for a verdict must not stall a live
// request.
func TestFSWriteFailureWithoutReaderVerdict__ReportsConnectionLost(t *testing.T) {
	writeErr := errors.New("write refused")
	conn := &covRPCUnresponsiveConn{writeErr: writeErr, closed: make(chan struct{})}
	fs := NewFS(Target{})
	fs.dial = func(context.Context) (net.Conn, error) { return conn, nil }
	t.Cleanup(func() { fs.Close() })
	_, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/"})
	if err == nil {
		t.Fatal("a connection that refused writes was reported as usable")
	}
	if !errors.Is(err, writeErr) {
		t.Fatalf("error = %v, want the write symptom", err)
	}
	if !bytes.Contains([]byte(err.Error()), []byte("filesystem connection lost")) {
		t.Fatalf("error = %v, want it to name the lost connection", err)
	}
}

// A Close that lands while the first dial is in flight wins: the late
// connection is closed and the request is rejected as closed.
func TestFSClosedDuringFirstDial__ClosesLateConnection(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { server.Close() })
	fs := NewFS(Target{})
	var once sync.Once
	fs.dial = func(context.Context) (net.Conn, error) {
		once.Do(func() { fs.Close() })
		return client, nil
	}
	if _, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/"}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("request after a Close during dial = %v, want net.ErrClosed", err)
	}
	server.SetReadDeadline(time.Now().Add(rpcLifetimeTimeout))
	if _, err := proto.ReadFrame(server); err == nil {
		t.Fatal("the connection that arrived after Close was left open")
	}
}

// A Close that lands while the session frame is being written still rejects the
// first request and closes the transport, instead of serving a session that
// was already shut down.
func TestFSClosedDuringSessionFrameWrite__RejectsAndCloses(t *testing.T) {
	client, server := net.Pipe()
	fs := NewFS(Target{})
	var once sync.Once
	wrapped := &covRPCCloseOnFirstWrite{Conn: client, close: func() { once.Do(func() { fs.Close() }) }}
	fs.dial = func(context.Context) (net.Conn, error) { return wrapped, nil }
	t.Cleanup(func() { server.Close() })
	fs.SetSession("token")

	go func() {
		server.SetReadDeadline(time.Now().Add(rpcLifetimeTimeout))
		for {
			if _, err := proto.ReadFrame(server); err != nil {
				return
			}
		}
	}()
	if _, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/"}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("request = %v, want net.ErrClosed", err)
	}
}

type covRPCCloseOnFirstWrite struct {
	net.Conn
	once  sync.Once
	close func()
}

func (c *covRPCCloseOnFirstWrite) Write(p []byte) (int, error) {
	c.once.Do(c.close)
	return c.Conn.Write(p)
}

// A failed read of the file body reports that errno and still releases the
// handle.
func TestFSReadFilePreadFailure__ReturnsErrorAndClosesHandle(t *testing.T) {
	var closedHandle uint64
	fs := covRPCStartRaw(t, func(conn net.Conn) {
		for {
			f, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			req, err := proto.DecodeFxReq(f.Payload)
			if err != nil {
				return
			}
			var resp *proto.FxResp
			switch req.Op {
			case proto.FxOpen:
				resp = covRPCReply(proto.KHandle, 31)
			case proto.FxFstat:
				resp = &proto.FxResp{Kind: proto.KStat, Attr: proto.Attr{Size: 4}}
			case proto.FxPread:
				resp = &proto.FxResp{Kind: proto.KErr, Errno: uint32(syscall.EIO), Err: "read detail"}
			case proto.FxClose:
				closedHandle = req.Handle
				resp = covRPCReply(proto.KOk, 0)
			default:
				return
			}
			resp.ID = req.ID
			if proto.WriteFrame(conn, proto.TFxResp, resp.Encode()) != nil {
				return
			}
		}
	})
	if _, _, err := fs.ReadFile("/body"); !errors.Is(err, syscall.EIO) {
		t.Fatalf("ReadFile error = %v, want EIO", err)
	}
	if closedHandle != 31 {
		t.Fatalf("closed handle = %d, want 31", closedHandle)
	}
}

// A refused open fails the whole write with the daemon's errno and creates
// nothing.
func TestFSWriteFileOpenFailure__ReturnsDaemonErrno(t *testing.T) {
	fs, log := covRPCStartFake(t, func(req *proto.FxReq) *proto.FxResp {
		return &proto.FxResp{Kind: proto.KErr, Errno: uint32(syscall.EACCES), Err: "open detail"}
	})
	if err := fs.WriteFile("/name", []byte("body")); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("WriteFile error = %v, want EACCES", err)
	}
	if ops := log.ops(); len(ops) != 1 || ops[0] != proto.FxOpen {
		t.Fatalf("daemon ops = %v, want only the refused open", ops)
	}
}

// A CA file that contains no certificate is a configuration mistake the client
// reports before any connection is attempted.
func TestTLSConfigCAFileWithoutCertificates__Rejects(t *testing.T) {
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, []byte("this is not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := TLSConfig(ca, "", "", "daemon.example", false, false); err == nil {
		t.Fatal("a CA file with no certificates produced a usable client config")
	} else if !bytes.Contains([]byte(err.Error()), []byte("no certificates")) {
		t.Fatalf("error = %v, want the empty-CA message", err)
	}
}

// A certificate and key that do not load are refused while the transport is
// built, not at the first handshake.
func TestTLSConfigUnreadableKeyPair__Rejects(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	for _, p := range []string{certPath, keyPath} {
		if err := os.WriteFile(p, []byte("not a key pair"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := TLSConfig("", certPath, keyPath, "daemon", false, true); err == nil {
		t.Fatal("an unreadable key pair was accepted")
	}
}

// A network transport with authenticated TLS connects to the configured
// address and returns the TLS connection.
func TestDialContextNetworkAddressWithTLS__Connects(t *testing.T) {
	certPath, keyPath := testCertificate(t)
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			accepted <- err
			return
		}
		defer conn.Close()
		accepted <- conn.(*tls.Conn).Handshake()
	}()
	target := Target{
		Address:   ln.Addr().String(),
		TLSConfig: &tls.Config{InsecureSkipVerify: true},
	}
	conn, err := target.DialContext(context.Background())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	if got := conn.RemoteAddr(); got == nil {
		t.Fatal("the TLS connection reports no remote address")
	}
	if err := awaitRPC(t, accepted); err != nil {
		t.Fatalf("server handshake: %v", err)
	}
}
