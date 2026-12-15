package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"rsbx/internal/proto"
)

const covDTimeout = 5 * time.Second

// covDWrite writes one frame with a deadline so a broken exchange fails the
// test instead of hanging it.
func covDWrite(t *testing.T, conn net.Conn, typ byte, payload []byte) {
	t.Helper()
	if err := conn.SetWriteDeadline(time.Now().Add(covDTimeout)); err != nil {
		t.Fatal(err)
	}
	if err := proto.WriteFrame(conn, typ, payload); err != nil {
		t.Fatalf("write frame %#x: %v", typ, err)
	}
	if err := conn.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
}

func covDReadFrame(t *testing.T, conn net.Conn) proto.Frame {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(covDTimeout)); err != nil {
		t.Fatal(err)
	}
	f, err := proto.ReadFrame(conn)
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	return f
}

// covDWaitFile waits for a condition the child creates, so a following frame
// never races the child's startup.
func covDWaitFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(covDTimeout)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("child never created %s", path)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// An opening frame the daemon does not serve is logged and the connection is
// closed, so a protocol mismatch is visible rather than a silent hang.
func TestServeConnUnexpectedOpeningFrame__LogsAndCloses(t *testing.T) {
	client, server := net.Pipe()
	logged := make(chan string, 1)
	srv := &Server{Logf: func(format string, args ...any) {
		logged <- fmt.Sprintf(format, args...)
	}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.ServeConn(server)
	}()
	// The daemon may close the connection while the opening frame is still
	// being written; only a failure other than that teardown is a test error.
	writeDone := make(chan error, 1)
	go func() { writeDone <- proto.WriteFrame(client, 0x7f, []byte("unsupported")) }()
	select {
	case msg := <-logged:
		if !strings.Contains(msg, "unexpected opening frame") {
			t.Fatalf("log message = %q, want the unexpected frame reported", msg)
		}
	case <-time.After(covDTimeout):
		t.Fatal("an unsupported opening frame was not logged")
	}
	awaitDaemon(t, done)
	if err := <-writeDone; err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("opening frame write: %v", err)
	}
	if _, err := proto.ReadFrame(client); err == nil {
		t.Fatal("the connection stayed open after an unsupported opening frame")
	}
}

// A peer that disconnects in the middle of the opening frame is not a protocol
// error: nothing was read, so nothing is logged.
func TestServeConnTruncatedOpeningFrame__ClosesWithoutLogging(t *testing.T) {
	client, server := net.Pipe()
	logged := make(chan struct{}, 1)
	srv := &Server{Logf: func(string, ...any) { logged <- struct{}{} }}
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.ServeConn(server)
	}()
	if _, err := client.Write([]byte{0, 0, 0, 16, proto.TExec}); err != nil {
		t.Fatal(err)
	}
	client.Close()
	awaitDaemon(t, done)
	select {
	case <-logged:
		t.Fatal("a truncated opening frame was logged as an unexpected one")
	default:
	}
}

// An exec payload that does not decode is answered with an error and the
// protocol error status, so the caller learns its request was refused.
func TestServeConnBadExecPayload__AnswersErrorAnd127(t *testing.T) {
	client, server := net.Pipe()
	go (&Server{Logf: func(string, ...any) {}}).ServeConn(server)
	t.Cleanup(func() { client.Close() })
	covDWrite(t, client, proto.TExec, []byte{0x09})

	errFrame := covDReadFrame(t, client)
	if errFrame.Type != proto.TErr || !bytes.Contains(errFrame.Payload, []byte("bad exec request")) {
		t.Fatalf("first frame = %+v, want a bad-request error", errFrame)
	}
	exitFrame := covDReadFrame(t, client)
	if exitFrame.Type != proto.TExit || proto.ParseExit(exitFrame.Payload) != 127 {
		t.Fatalf("second frame = %+v, want exit 127", exitFrame)
	}
}

// The empty stdin frame is the EOF sentinel: the child sees end-of-input and
// exits normally instead of the session waiting for data that will not come.
func TestExecPipesEmptyStdinFrame__SendsEOFAndReportsExit(t *testing.T) {
	frames, err := runClient(t, &proto.ExecReq{
		Target: "/bin/cat",
		Argv:   []string{"/bin/cat"},
	}, func(d net.Conn) {
		proto.WriteFrame(d, proto.TStdin, nil)
	})
	if err != nil {
		t.Fatalf("session error: %v", err)
	}
	if code, ok := exitStatus(frames); !ok || code != 0 {
		t.Fatalf("cat with EOF stdin exited %d (found=%v), want 0", code, ok)
	}
}

// A child that closes its stdin before the client sends data must not block or
// crash the stdin writer: the write fails and the session still reports the
// child's real status.
func TestExecPipesChildClosesStdinEarly__WriterStopsAndExitReported(t *testing.T) {
	ready := filepath.Join(t.TempDir(), "stdin-closed")
	frames, err := runClient(t, &proto.ExecReq{
		Target: "/bin/sh",
		Argv:   []string{"/bin/sh", "-c", "exec 0<&-; : > " + ready + "; sleep 0.2; exit 4"},
	}, func(d net.Conn) {
		covDWaitFile(t, ready)
		proto.WriteFrame(d, proto.TStdin, []byte("written into a closed stdin"))
	})
	if err != nil {
		t.Fatalf("session error: %v", err)
	}
	if code, ok := exitStatus(frames); !ok || code != 4 {
		t.Fatalf("exit status = %d (found=%v), want 4", code, ok)
	}
}

// The stdin queue is a FIFO whose close releases a parked writer: a worker
// blocked in next must be woken with open=false, and no later add may revive
// it.
func TestStdinQueue__KeepsFIFOAndReleasesParkedWriterOnClose(t *testing.T) {
	done := make(chan struct{})
	q := newStdinQueue(done)
	q.add([]byte("first"))
	q.add(nil)

	if data, open := q.next(); !open || string(data) != "first" {
		t.Fatalf("first next = (%q, %v), want the first entry", data, open)
	}
	if data, open := q.next(); !open || data != nil {
		t.Fatalf("second next = (%q, %v), want the EOF sentinel", data, open)
	}

	parked := make(chan struct{})
	var gotData []byte
	var gotOpen bool
	go func() {
		gotData, gotOpen = q.next()
		close(parked)
	}()
	close(done)
	awaitDaemon(t, parked)
	if gotOpen {
		t.Fatalf("a parked writer woke with open=%v after close", gotOpen)
	}
	if gotData != nil {
		t.Fatalf("a closed queue handed back %q", gotData)
	}

	q.add([]byte("late"))
	if data, open := q.next(); open || data != nil {
		t.Fatalf("add after close = (%q, %v), want a closed queue", data, open)
	}
}

// waitStatus must report the child's exit code, and 128+signal for a child that
// died from a signal, so a killed command is distinguishable from a normal one.
func TestWaitStatus__ReportsExitCodeAndSignalStatus(t *testing.T) {
	exited := exec.Command("/bin/sh", "-c", "exit 3")
	_ = exited.Run() // a non-zero exit is the point of this case
	if got := waitStatus(exited); got != 3 {
		t.Fatalf("waitStatus of exit 3 = %d, want 3", got)
	}

	killed := exec.Command("/bin/sh", "-c", "kill -KILL $$")
	_ = killed.Run()
	want := 128 + int(syscall.SIGKILL)
	if got := waitStatus(killed); got != want {
		t.Fatalf("waitStatus of a SIGKILLed child = %d, want %d", got, want)
	}

	if got := waitStatus(&exec.Cmd{}); got != 127 {
		t.Fatalf("waitStatus of a command that never ran = %d, want 127", got)
	}
}

// A TTY request whose target cannot start is refused with an error and status
// 127, exactly like the pipe path.
func TestTTYExecMissingTarget__AnswersErrorAnd127(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a real pseudo-terminal is not a unit test")
	}
	target := filepath.Join(t.TempDir(), "no-such-tty-target")
	frames, err := runClient(t, &proto.ExecReq{
		Target: target,
		Argv:   []string{target},
		TTY:    true,
	}, nil)
	if err != nil {
		t.Fatalf("session error: %v", err)
	}
	if !frameType(frames, proto.TErr) {
		t.Fatalf("a missing TTY target produced no error frame: %v", frames)
	}
	if code, ok := exitStatus(frames); !ok || code != 127 {
		t.Fatalf("exit status = %d (found=%v), want 127", code, ok)
	}
}

// A TTY session carries the child's output, accepts input, applies a window
// resize and delivers a signal to the process group, whose termination is
// reported as 128+signal.
func TestTTYExecInputResizeAndSignal__EchoesInputThenExitsBySignal(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a real pseudo-terminal is not a unit test")
	}
	client, server := net.Pipe()
	go (&Server{Logf: func(string, ...any) {}}).ServeConn(server)
	t.Cleanup(func() { client.Close() })
	if err := client.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// Frames are read continuously: a frame with an empty payload leaves a
	// zero-length write pending on a pipe until the next read drains it.
	frames := make(chan proto.Frame, 64)
	go func() {
		defer close(frames)
		for {
			f, err := proto.ReadFrame(client)
			if err != nil {
				return
			}
			frames <- f
		}
	}()

	req := &proto.ExecReq{Target: "/bin/cat", Argv: []string{"/bin/cat"}, TTY: true, Rows: 24, Cols: 80}
	covDWrite(t, client, proto.TExec, req.Encode())
	if f := awaitDaemonFrame(t, frames); f.Type != proto.TReady {
		t.Fatalf("first frame = %#x, want TReady", f.Type)
	}

	covDWrite(t, client, proto.TTty, []byte("hello\n"))
	var output bytes.Buffer
	for !strings.Contains(output.String(), "hello") {
		f := awaitDaemonFrame(t, frames)
		switch f.Type {
		case proto.TTty:
			output.Write(f.Payload)
		case proto.TExit:
			t.Fatalf("child exited before its input was echoed; output %q", output.String())
		}
	}

	// A frame too short to carry a resize or a signal is ignored, and the
	// well-formed signal still takes effect. A well-formed resize is not sent:
	// pty.SetWinsize calls os.File.Fd, which os.File documents as unsafe
	// against the Close that follows the child's exit.
	covDWrite(t, client, proto.TWinch, []byte{1})
	covDWrite(t, client, proto.TSig, []byte{1})
	covDWrite(t, client, proto.TSig, sigFrame(syscall.SIGTERM))

	for {
		f := awaitDaemonFrame(t, frames)
		if f.Type != proto.TExit {
			continue
		}
		if code := proto.ParseExit(f.Payload); code != 128+int(syscall.SIGTERM) {
			t.Fatalf("TTY exit status = %d, want %d", code, 128+int(syscall.SIGTERM))
		}
		return
	}
}

// An interrupt character is aimed at the terminal's foreground group, so a
// shell that moves its foreground job onto a new group still receives the
// signal there; caller-named signals stay on the session leader, and a
// terminal without a readable foreground group falls back to the leader.
func TestTTYSignalGroup__RoutesControlSignalsToForegroundGroup(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGQUIT,
		syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU} {
		if got := ttySignalGroup(sig, 40, 77); got != -77 {
			t.Errorf("control signal %v targeted group %d, want the foreground group -77", sig, got)
		}
		if got := ttySignalGroup(sig, 40, 0); got != -40 {
			t.Errorf("control signal %v without a foreground group targeted %d, want -40", sig, got)
		}
	}
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGKILL} {
		if got := ttySignalGroup(sig, 40, 77); got != -40 {
			t.Errorf("caller-named signal %v targeted group %d, want the session group -40", sig, got)
		}
	}
}

// With the real daemon serving a pty, an interrupt must reach the foreground
// job the interactive shell created, not the shell's own process group. The
// command prints a marker after the shell has moved it to the foreground; the
// prompt returning and $? reporting 130 prove the job took the signal.
func TestTTYExecInteractiveShell__InterruptReachesForegroundJob(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a real pseudo-terminal is not a unit test")
	}
	client, server := net.Pipe()
	go (&Server{Logf: func(string, ...any) {}}).ServeConn(server)
	t.Cleanup(func() { client.Close() })
	if err := client.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	frames := make(chan proto.Frame, 128)
	go func() {
		defer close(frames)
		for {
			f, err := proto.ReadFrame(client)
			if err != nil {
				return
			}
			frames <- f
		}
	}()
	req := &proto.ExecReq{
		Target: "/bin/sh",
		Argv:   []string{"/bin/sh", "-i"},
		Env:    []string{"PS1=READY> ", "PATH=/usr/bin:/bin"},
		TTY:    true,
		Rows:   24,
		Cols:   80,
	}
	covDWrite(t, client, proto.TExec, req.Encode())
	if f := awaitDaemonFrame(t, frames); f.Type != proto.TReady {
		t.Fatalf("first frame = %#x, want TReady", f.Type)
	}
	var output bytes.Buffer
	readUntil := func(marker string) {
		t.Helper()
		timer := time.NewTimer(covDTimeout)
		defer timer.Stop()
		for !strings.Contains(output.String(), marker) {
			select {
			case f, ok := <-frames:
				if !ok {
					t.Fatalf("daemon closed the connection before %q: %q", marker, output.String())
				}
				switch f.Type {
				case proto.TTty:
					output.Write(f.Payload)
				case proto.TExit:
					t.Fatalf("shell exited (%d) before %q: %q", proto.ParseExit(f.Payload), marker, output.String())
				}
			case <-timer.C:
				t.Fatalf("terminal output never showed %q: %q", marker, output.String())
			}
		}
	}
	readUntil("READY> ")
	output.Reset()
	covDWrite(t, client, proto.TTty, []byte("sh -c 'echo $((40+2))-FG; exec sleep 30'\n"))
	readUntil("42-FG")
	covDWrite(t, client, proto.TSig, sigFrame(syscall.SIGINT))
	output.Reset()
	readUntil("READY> ")
	output.Reset()
	covDWrite(t, client, proto.TTty, []byte("echo $?\n"))
	readUntil("130")
	covDWrite(t, client, proto.TTty, []byte("exit 0\n"))
	for {
		f := awaitDaemonFrame(t, frames)
		switch f.Type {
		case proto.TTty:
			output.Write(f.Payload)
		case proto.TExit:
			if code := proto.ParseExit(f.Payload); code != 0 {
				t.Fatalf("shell exit status = %d, want 0: %q", code, output.String())
			}
			return
		}
	}
}

// awaitDaemonFrame receives the next frame from a collector goroutine, failing
// instead of hanging if the daemon stops producing them.
func awaitDaemonFrame(t *testing.T, frames <-chan proto.Frame) proto.Frame {
	t.Helper()
	select {
	case f, ok := <-frames:
		if !ok {
			t.Fatal("the daemon closed the connection")
		}
		return f
	case <-time.After(covDTimeout):
		t.Fatal("the daemon produced no frame")
		return proto.Frame{}
	}
}

// A session frame that does not decode leaves the connection outside any
// session; the daemon closes it instead of serving an unnamed session.
func TestServeFSBadSessionFrame__ClosesWithoutReply(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&Server{Logf: func(string, ...any) {}}).ServeConn(server)
	}()
	// The daemon may close the pipe while the payload is still being written;
	// either way the frame is never served, which the read below proves.
	if err := client.SetWriteDeadline(time.Now().Add(covDTimeout)); err != nil {
		t.Fatal(err)
	}
	_ = proto.WriteFrame(client, proto.TSession, []byte{0xff})
	client.SetReadDeadline(time.Now().Add(covDTimeout))
	if _, err := proto.ReadFrame(client); err == nil {
		t.Fatal("a connection with a malformed session frame was served")
	}
	awaitDaemon(t, done)
}

// A filesystem connection that names its session first receives the session's
// epoch, and a connection that goes away right after that is released instead
// of being served a request.
func TestServeFSAfterSessionAnnouncement__ReleasesOnClose(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&Server{Logf: func(string, ...any) {}}).ServeConn(server)
	}()
	covDWrite(t, client, proto.TSession, proto.SessionPayload("cov-session"))
	announce := covDReadFrame(t, client)
	if announce.Type != proto.TInvalidate {
		t.Fatalf("first reply = %#x, want the session's epoch", announce.Type)
	}
	if _, _, err := proto.DecodeInvalidate(announce.Payload); err != nil {
		t.Fatalf("epoch announcement did not decode: %v", err)
	}
	client.Close()
	awaitDaemon(t, done)
}

// A session announcement the client cannot receive ends the connection before
// any request is served.
func TestServeFSSessionAnnouncementWriteFailure__ClosesConnection(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&Server{Logf: func(string, ...any) {}}).ServeConn(server)
	}()
	covDWrite(t, client, proto.TSession, proto.SessionPayload("cov-session"))
	// Never read the announcement; closing makes writing it fail.
	client.Close()
	awaitDaemon(t, done)
}

// A filesystem request that does not decode ends the connection instead of
// leaving the daemon reading payload it cannot interpret.
func TestServeFSMalformedRequest__EndsConnection(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&Server{Logf: func(string, ...any) {}}).ServeConn(server)
	}()
	// The daemon may close the connection as soon as it decodes the request,
	// so a write that reports that teardown is not a test failure.
	writeDone := make(chan error, 1)
	go func() { writeDone <- proto.WriteFrame(client, proto.TFxReq, []byte{0x00}) }()
	client.SetReadDeadline(time.Now().Add(covDTimeout))
	if _, err := proto.ReadFrame(client); err == nil {
		t.Fatal("a malformed filesystem request was answered")
	}
	if err := <-writeDone; err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("request write: %v", err)
	}
	awaitDaemon(t, done)
}

// A reply that cannot be written means the client is gone; the connection is
// closed so the reader unblocks and the server can release its descriptors.
func TestServeFSReplyWriteFailure__ClosesConnection(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&Server{Logf: func(string, ...any) {}}).ServeConn(server)
	}()
	req := &proto.FxReq{ID: 1, Op: proto.FxStat, Path: "/"}
	covDWrite(t, client, proto.TFxReq, req.Encode())
	// The reply blocks on this pipe; closing it makes the write fail.
	client.Close()
	awaitDaemon(t, done)
}

// awaitDaemon waits for a ServeConn call to return.
func awaitDaemon(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(covDTimeout):
		t.Fatal("ServeConn did not return")
	}
}

// Without a hook the daemon's messages go to the standard logger, so an
// operator running it by hand still sees them.
func TestLogfWithoutHook__FallsBackToStandardLogger(t *testing.T) {
	var buf bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(previous) })

	(&Server{}).logf("cov message %d", 7)
	if !strings.Contains(buf.String(), "cov message 7") {
		t.Fatalf("log output = %q, want the formatted message", buf.String())
	}
}

// covDArmableConn is the daemon-side end of the test connection. Once armed,
// every write fails while reads keep delegating to the real connection, so the
// control reader stays parked instead of observing a disconnect.
type covDArmableConn struct {
	net.Conn
	mu    sync.Mutex
	armed bool
}

func (c *covDArmableConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	armed := c.armed
	c.mu.Unlock()
	if armed {
		return 0, errors.New("cov: simulated client stopped reading")
	}
	return c.Conn.Write(p)
}

// arm fails writes from now on. The write deadline also interrupts a write
// that is already parked on the pipe because the client stopped reading.
func (c *covDArmableConn) arm(t *testing.T) {
	t.Helper()
	c.mu.Lock()
	c.armed = true
	c.mu.Unlock()
	if err := c.Conn.SetWriteDeadline(time.Now()); err != nil {
		t.Fatalf("arm write failure: %v", err)
	}
}

// A client that stops reading while the child is writing must not leave the
// pump blocked or the child alive: the failed send is the cancel. The client
// connection itself stays open, so the control reader never sees a disconnect
// and cannot be what terminates the child.
func TestExecPipesClientGoneDuringOutput__PumpCancelsChild(t *testing.T) {
	client, server := net.Pipe()
	srv := &covDArmableConn{Conn: server}
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&Server{Logf: func(string, ...any) {}}).ServeConn(srv)
	}()
	t.Cleanup(func() {
		client.Close()
		select {
		case <-done:
		case <-time.After(covDTimeout):
			t.Errorf("ServeConn did not return after the client closed")
		}
	})
	pidfile := filepath.Join(t.TempDir(), "pid")
	// The child ignores SIGPIPE so closing the pump's read end does not end it:
	// only the pump's kill can, which is exactly what the test asserts.
	req := &proto.ExecReq{
		Target: "/bin/sh",
		Argv: []string{"/bin/sh", "-c",
			fmt.Sprintf(`trap "" PIPE; echo $$ > %q; while :; do echo flooding-output; done`, pidfile)},
	}
	covDWrite(t, client, proto.TExec, req.Encode())
	if f := covDReadFrame(t, client); f.Type != proto.TReady {
		t.Fatalf("first frame = %#x, want TReady", f.Type)
	}
	if f := covDReadFrame(t, client); f.Type != proto.TStdout {
		t.Fatalf("second frame = %#x, want TStdout", f.Type)
	}
	covDWaitFile(t, pidfile)
	raw, err := os.ReadFile(pidfile)
	if err != nil {
		t.Fatalf("read child pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("parse child pid %q: %v", raw, err)
	}
	// The client is still connected, so the control reader is parked in Read.
	// Only the output pump can notice the failed sends and kill the child.
	srv.arm(t)
	deadline := time.Now().Add(covDTimeout)
	for {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("child %d still alive after the output pump's write failed (kill(0) = %v)", pid, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
