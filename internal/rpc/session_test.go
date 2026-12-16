package rpc

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"rsbx/internal/proto"
	"rsbx/internal/pty"
)

// covSessionExecRequest starts a fake daemon that hands the decoded exec
// request to the test and then speaks the scripted frames, so every assertion
// about stdio and the exit status is made on real wire traffic.
func covSessionExecRequest(t *testing.T, script func(net.Conn, *proto.ExecReq)) (*chan *proto.ExecReq, Target) {
	t.Helper()
	seen := make(chan *proto.ExecReq, 1)
	target := covReverseStartServer(t, func(conn net.Conn) {
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		f, err := proto.ReadFrame(conn)
		if err != nil || f.Type != proto.TExec {
			return
		}
		req, err := proto.DecodeExecReq(f.Payload)
		if err != nil {
			return
		}
		seen <- req
		script(conn, req)
	})
	return &seen, target
}

// The public session entry points stream the daemon's output and return the
// exit status it reported.
func TestRunSessionOverSocket__StreamsFramesAndReturnsExitStatus(t *testing.T) {
	seen, target := covSessionExecRequest(t, func(conn net.Conn, _ *proto.ExecReq) {
		proto.WriteFrame(conn, proto.TReady, nil)
		proto.WriteFrame(conn, proto.TStdout, []byte("out"))
		proto.WriteFrame(conn, proto.TStderr, []byte("err"))
		proto.WriteFrame(conn, proto.TErr, []byte("warn"))
		proto.WriteFrame(conn, proto.TExit, proto.ExitPayload(7))
	})
	var stdout, stderr bytes.Buffer
	code, err := RunSession(target, &proto.ExecReq{
		Target: "/bin/echo",
		Argv:   []string{"/bin/echo", "hello"},
		Dir:    "/tmp",
	}, strings.NewReader(""), &stdout, &stderr)
	if err != nil {
		t.Fatalf("RunSession: %v", err)
	}
	if code != 7 {
		t.Fatalf("exit status = %d, want 7", code)
	}
	if stdout.String() != "out" {
		t.Fatalf("stdout = %q, want %q", stdout.String(), "out")
	}
	if stderr.String() != "errwarn\n" {
		t.Fatalf("stderr = %q, want the stderr bytes and the daemon's terminated error", stderr.String())
	}
	req := awaitRPC(t, *seen)
	if req.Target != "/bin/echo" || len(req.Argv) != 2 || req.Argv[1] != "hello" || req.Dir != "/tmp" {
		t.Fatalf("daemon received %+v, want the request the caller built", req)
	}
}

// With a TTY the daemon's stderr is the display the caller sees, so it travels
// on stdout and the separate stderr writer stays untouched.
func TestRunSessionTTY__MergesStderrIntoStdout(t *testing.T) {
	_, target := covSessionExecRequest(t, func(conn net.Conn, _ *proto.ExecReq) {
		proto.WriteFrame(conn, proto.TReady, nil)
		proto.WriteFrame(conn, proto.TTty, []byte("tty-bytes"))
		proto.WriteFrame(conn, proto.TStderr, []byte("warn"))
		proto.WriteFrame(conn, proto.TExit, proto.ExitPayload(0))
	})
	var stdout, stderr bytes.Buffer
	ctx := context.Background()
	code, err := RunSessionContext(ctx, target, &proto.ExecReq{
		Target: "/bin/sh",
		Argv:   []string{"/bin/sh"},
		TTY:    true,
	}, strings.NewReader(""), &stdout, &stderr)
	if err != nil || code != 0 {
		t.Fatalf("session = (%d, %v), want (0, nil)", code, err)
	}
	if stdout.String() != "tty-byteswarn" {
		t.Fatalf("stdout = %q, want the pty bytes and stderr merged", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want nothing with a TTY", stderr.String())
	}
}

// Stdin is forwarded as frames and terminated with an empty frame, which is the
// EOF the daemon's stdin writer recognises.
func TestRunSessionStdin__SendsDataThenEOFSentinel(t *testing.T) {
	steps := make(chan []byte, 4)
	_, target := covSessionExecRequest(t, func(conn net.Conn, _ *proto.ExecReq) {
		for {
			f, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			if f.Type != proto.TStdin {
				return
			}
			steps <- f.Payload
			if len(f.Payload) == 0 {
				proto.WriteFrame(conn, proto.TExit, proto.ExitPayload(0))
				return
			}
		}
	})
	code, err := RunSession(target, &proto.ExecReq{
		Target: "/bin/cat",
		Argv:   []string{"/bin/cat"},
	}, strings.NewReader("abc"), io.Discard, io.Discard)
	if err != nil || code != 0 {
		t.Fatalf("session = (%d, %v), want (0, nil)", code, err)
	}
	if got := awaitRPC(t, steps); string(got) != "abc" {
		t.Fatalf("first stdin frame = %q, want abc", got)
	}
	if got := awaitRPC(t, steps); len(got) != 0 {
		t.Fatalf("second stdin frame = %q, want the empty EOF sentinel", got)
	}
}

type covSessionRefusingConn struct {
	mu     sync.Mutex
	closed bool
	err    error
}

func (c *covSessionRefusingConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *covSessionRefusingConn) Write([]byte) (int, error) {
	return 0, c.err
}
func (c *covSessionRefusingConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return nil
}
func (c *covSessionRefusingConn) LocalAddr() net.Addr              { return nil }
func (c *covSessionRefusingConn) RemoteAddr() net.Addr             { return nil }
func (c *covSessionRefusingConn) SetDeadline(time.Time) error      { return nil }
func (c *covSessionRefusingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *covSessionRefusingConn) SetWriteDeadline(time.Time) error { return nil }

// A daemon that refuses the exec frame fails the session with the write cause;
// the transport is closed so nothing is left half-open.
func TestRunSessionExecWriteFailure__Returns127WithCause(t *testing.T) {
	writeErr := errors.New("exec frame refused")
	conn := &covSessionRefusingConn{err: writeErr}
	code, err := runSession(context.Background(), func(context.Context) (net.Conn, error) {
		return conn, nil
	}, &proto.ExecReq{Target: "/bin/true", Argv: []string{"/bin/true"}},
		strings.NewReader(""), io.Discard, io.Discard)
	if code != 127 || !errors.Is(err, writeErr) {
		t.Fatalf("session = (%d, %v), want (127, refused write)", code, err)
	}
	conn.mu.Lock()
	closed := conn.closed
	conn.mu.Unlock()
	if !closed {
		t.Fatal("the transport of a failed session was left open")
	}
}

// A window resize becomes a TWinch frame carrying the geometry the terminal
// reports. The signal is sent until the session's handler is known to be live:
// a SIGWINCH that arrives before signal.Notify is harmless and lost.
func TestRunSessionSIGWINCH__ForwardsTerminalSize(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a real pseudo-terminal is not a unit test")
	}
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no /dev/ptmx, so a terminal size cannot be produced")
	}
	master, slave, err := pty.Open()
	if err != nil {
		t.Skipf("open pty: %v", err)
	}
	t.Cleanup(func() { master.Close(); slave.Close() })
	const rows, cols = 31, 101
	if err := pty.SetWinsize(master, rows, cols); err != nil {
		t.Fatal(err)
	}
	winch := make(chan []byte, 1)
	_, target := covSessionExecRequest(t, func(conn net.Conn, _ *proto.ExecReq) {
		for {
			f, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			if f.Type == proto.TWinch {
				winch <- f.Payload
				proto.WriteFrame(conn, proto.TExit, proto.ExitPayload(0))
				return
			}
		}
	})
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 400 {
			select {
			case <-stop:
				return
			default:
			}
			syscall.Kill(os.Getpid(), syscall.SIGWINCH)
			time.Sleep(5 * time.Millisecond)
		}
	}()
	code, err := RunSession(target, &proto.ExecReq{
		Target: "/bin/sh",
		Argv:   []string{"/bin/sh"},
	}, slave, io.Discard, io.Discard)
	close(stop)
	wg.Wait()
	if err != nil || code != 0 {
		t.Fatalf("session = (%d, %v), want (0, nil)", code, err)
	}
	payload := awaitRPC(t, winch)
	if len(payload) < 4 {
		t.Fatalf("TWinch payload = %v, want rows and cols", payload)
	}
	if gotRows, gotCols := binary.BigEndian.Uint16(payload[0:2]), binary.BigEndian.Uint16(payload[2:4]); gotRows != rows || gotCols != cols {
		t.Fatalf("forwarded terminal size = %dx%d, want %dx%d", gotRows, gotCols, rows, cols)
	}
}

type covSessionFailWriter struct{ err error }

func (w covSessionFailWriter) Write([]byte) (int, error) { return 0, w.err }

// A caller whose stderr writer fails stops the session instead of silently
// dropping the daemon's error text.
func TestRunSessionErrorFrameWriteFailure__Returns127WithCause(t *testing.T) {
	writeErr := errors.New("stderr is gone")
	_, target := covSessionExecRequest(t, func(conn net.Conn, _ *proto.ExecReq) {
		proto.WriteFrame(conn, proto.TReady, nil)
		proto.WriteFrame(conn, proto.TErr, []byte("remote failure"))
	})
	code, err := RunSession(target, &proto.ExecReq{
		Target: "/bin/false",
		Argv:   []string{"/bin/false"},
	}, strings.NewReader(""), io.Discard, covSessionFailWriter{err: writeErr})
	if code != 127 || !errors.Is(err, writeErr) {
		t.Fatalf("session = (%d, %v), want (127, the failing stderr)", code, err)
	}
}

// A write failure on an already-canceled session reports the cancellation, not
// a transport symptom, because that is what the caller asked for.
func TestRunSessionWriteFailureAfterCancel__ReportsCanceled(t *testing.T) {
	writeErr := errors.New("transport closed")
	conn := &covSessionRefusingConn{err: writeErr}
	ctx, cancel := context.WithCancel(context.Background())
	code, err := runSession(ctx, func(context.Context) (net.Conn, error) {
		cancel()
		return conn, nil
	}, &proto.ExecReq{Target: "/bin/true", Argv: []string{"/bin/true"}},
		strings.NewReader(""), io.Discard, io.Discard)
	if code != 127 || !errors.Is(err, context.Canceled) {
		t.Fatalf("session = (%d, %v), want (127, canceled)", code, err)
	}
}

// covSessionFailReader fails the very first read of the caller's stdin.
type covSessionFailReader struct{ err error }

func (r covSessionFailReader) Read([]byte) (int, error) { return 0, r.err }

// A stdin reader that fails with something other than EOF is not treated as
// end-of-input: the session tears the transport down and reports a disconnect.
func TestRunSessionStdinReadError__ClosesTransport(t *testing.T) {
	readErr := errors.New("stdin device failed")
	client, daemon := net.Pipe()
	t.Cleanup(func() { daemon.Close() })
	served := make(chan error, 1)
	go func() {
		if _, err := proto.ReadFrame(daemon); err != nil {
			served <- err
			return
		}
		_, err := proto.ReadFrame(daemon)
		served <- err
	}()
	code, err := runSession(context.Background(), func(context.Context) (net.Conn, error) {
		return client, nil
	}, &proto.ExecReq{Target: "/bin/cat", Argv: []string{"/bin/cat"}},
		covSessionFailReader{err: readErr}, io.Discard, io.Discard)
	if code != 127 || err == nil {
		t.Fatalf("session = (%d, %v), want a disconnect failure", code, err)
	}
	if servedErr := awaitRPC(t, served); !errors.Is(servedErr, io.EOF) {
		t.Fatalf("daemon saw %v, want the transport closed", servedErr)
	}
}

// covSessionStdinWriteRefusingConn accepts the exec frame, then refuses the
// next write and only then lets its reader report EOF.
type covSessionStdinWriteRefusingConn struct {
	mu        sync.Mutex
	writes    int
	allowed   int
	writeErr  error
	failed    chan struct{}
	failClose sync.Once
}

func (c *covSessionStdinWriteRefusingConn) Read([]byte) (int, error) {
	<-c.failed
	return 0, io.EOF
}
func (c *covSessionStdinWriteRefusingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes++
	allowed := c.writes <= c.allowed
	c.mu.Unlock()
	if allowed {
		return len(p), nil
	}
	c.failClose.Do(func() { close(c.failed) })
	return 0, c.writeErr
}
func (c *covSessionStdinWriteRefusingConn) Close() error                     { return nil }
func (c *covSessionStdinWriteRefusingConn) LocalAddr() net.Addr              { return nil }
func (c *covSessionStdinWriteRefusingConn) RemoteAddr() net.Addr             { return nil }
func (c *covSessionStdinWriteRefusingConn) SetDeadline(time.Time) error      { return nil }
func (c *covSessionStdinWriteRefusingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *covSessionStdinWriteRefusingConn) SetWriteDeadline(time.Time) error { return nil }

// A stdin frame that cannot be written stops the reader instead of looping on a
// dead transport.
func TestRunSessionStdinFrameWriteFailure__StopsReader(t *testing.T) {
	conn := &covSessionStdinWriteRefusingConn{
		allowed:  2, // the exec frame is written as a header and a payload
		writeErr: errors.New("stdin frame refused"),
		failed:   make(chan struct{}),
	}
	code, err := runSession(context.Background(), func(context.Context) (net.Conn, error) {
		return conn, nil
	}, &proto.ExecReq{Target: "/bin/cat", Argv: []string{"/bin/cat"}},
		strings.NewReader("some stdin data"), io.Discard, io.Discard)
	if code != 127 || err == nil {
		t.Fatalf("session = (%d, %v), want a disconnect failure", code, err)
	}
	select {
	case <-conn.failed:
	default:
		t.Fatal("the stdin writer never attempted its frame")
	}
}

// The before-read hook runs before every read of the caller's stdin, so the
// caller can re-check its terminal ownership in time; the file-backed reader
// keeps its own cancellation and joining, which a caller-supplied wrapper would
// lose.
func TestRunSessionBeforeRead__RunsBeforeEachReadAndKeepsFileStdinJoinable(t *testing.T) {
	input, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := input.WriteString("abc"); err != nil {
		t.Fatal(err)
	}
	if _, err := input.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	defer input.Close()

	var mu sync.Mutex
	hookCalls := 0
	hooked := make(chan int, 4)
	_, target := covSessionExecRequest(t, func(conn net.Conn, _ *proto.ExecReq) {
		for {
			f, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			if f.Type != proto.TStdin {
				return
			}
			mu.Lock()
			calls := hookCalls
			mu.Unlock()
			hooked <- calls
			if len(f.Payload) == 0 {
				proto.WriteFrame(conn, proto.TExit, proto.ExitPayload(0))
				return
			}
		}
	})
	code, err := RunSessionContextBeforeRead(context.Background(), target, &proto.ExecReq{
		Target: "/bin/cat",
		Argv:   []string{"/bin/cat"},
	}, input, io.Discard, io.Discard, TerminalHooks{BeforeWait: func() {
		mu.Lock()
		hookCalls++
		mu.Unlock()
	}})
	if err != nil || code != 0 {
		t.Fatalf("session = (%d, %v), want (0, nil)", code, err)
	}
	if got := awaitRPC(t, hooked); got < 1 {
		t.Fatalf("hook calls before the first stdin frame = %d, want at least the read that produced it", got)
	}
	if got := awaitRPC(t, hooked); got < 2 {
		t.Fatalf("hook calls before the EOF sentinel = %d, want a call per read", got)
	}
}

// A job already waiting for input must still re-read its terminal ownership: a
// foreground handover sends neither a byte nor a signal, so a hook that ran
// only when a read starts would leave the first key on the old rules.
func TestRunSessionBeforeRead__RereadsOwnershipWhileWaiting(t *testing.T) {
	input, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	defer writer.Close()
	var mu sync.Mutex
	calls := 0
	_, target := covSessionExecRequest(t, func(conn net.Conn, _ *proto.ExecReq) {
		for {
			f, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			if f.Type != proto.TStdin {
				return
			}
			if len(f.Payload) == 0 {
				proto.WriteFrame(conn, proto.TExit, proto.ExitPayload(0))
				return
			}
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() {
		// Nothing is written for a while: only the hook can produce a re-read.
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
			mu.Lock()
			rechecked := calls
			mu.Unlock()
			if rechecked >= 3 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		_, _ = writer.Write([]byte("x"))
		_ = writer.Close()
	}()
	code, err := RunSessionContextBeforeRead(ctx, target, &proto.ExecReq{
		Target: "/bin/cat",
		Argv:   []string{"/bin/cat"},
	}, input, io.Discard, io.Discard, TerminalHooks{BeforeWait: func() {
		mu.Lock()
		calls++
		mu.Unlock()
	}})
	if err != nil || code != 0 {
		t.Fatalf("session = (%d, %v), want (0, nil)", code, err)
	}
	mu.Lock()
	rechecked := calls
	mu.Unlock()
	if rechecked < 3 {
		t.Fatalf("hook calls while the read waited = %d, want a re-read before any input arrived", rechecked)
	}
}
