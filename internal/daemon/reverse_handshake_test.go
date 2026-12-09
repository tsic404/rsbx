package daemon

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"rsbx/internal/proto"
)

// covDReverseHandshakeFrame writes one frame on a reverse channel and fails
// the test if the daemon has already closed it.
func covDReverseHandshakeFrame(t *testing.T, conn net.Conn, typ byte, payload []byte) {
	t.Helper()
	covDWrite(t, conn, typ, payload)
}

func covDReverseCallID(t *testing.T, f proto.Frame) uint32 {
	t.Helper()
	if f.Type != proto.TExecLocal || len(f.Payload) < 4 {
		t.Fatalf("relayed frame = %#x (%d bytes), want a TExecLocal call", f.Type, len(f.Payload))
	}
	return binary.BigEndian.Uint32(f.Payload[:4])
}

// covDReverseNextExec reads until the next relayed call, skipping the cancel
// frames that ended earlier calls on the same channel.
func covDReverseNextExec(t *testing.T, channel net.Conn) uint32 {
	t.Helper()
	for {
		f := covDReadFrame(t, channel)
		if f.Type == proto.TLocalCancel {
			continue
		}
		return covDReverseCallID(t, f)
	}
}

func covDReverseIDBody(id uint32) []byte {
	body := make([]byte, 4)
	binary.BigEndian.PutUint32(body, id)
	return body
}

// covDReverseStubExec dials the published stub socket and asks for one command.
func covDReverseStubExec(t *testing.T, socket string, req *proto.ExecReq) net.Conn {
	t.Helper()
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatalf("dial stub socket: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := proto.WriteFrame(conn, proto.TExec, req.Encode()); err != nil {
		t.Fatalf("write stub request: %v", err)
	}
	return conn
}

func covDReverseStubReadFrame(t *testing.T, conn net.Conn) proto.Frame {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(covDTimeout))
	f, err := proto.ReadFrame(conn)
	if err != nil {
		t.Fatalf("read stub frame: %v", err)
	}
	return f
}

// A reverse handshake that carries a payload is a version the daemon does not
// serve; it is refused instead of silently ignored.
func TestReverseHandshakeWithPayload__RejectsUnsupported(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&Server{}).ReverseHandshake(server, []byte("future-version"))
	}()
	if err := client.SetReadDeadline(time.Now().Add(covDTimeout)); err != nil {
		t.Fatal(err)
	}
	f, err := proto.ReadFrame(client)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if f.Type != proto.TErr || !bytes.Contains(f.Payload, []byte("unsupported reverse handshake")) {
		t.Fatalf("reply = %+v, want an unsupported-handshake error", f)
	}
	client.Close()
	awaitDaemon(t, done)
}

// A temp directory that cannot be created fails the handshake with its cause;
// the client must not be told to use a socket that was never bound.
func TestReverseHandshakeTempDirFailure__ReportsError(t *testing.T) {
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&Server{}).ReverseHandshake(server, nil)
	}()
	if err := client.SetReadDeadline(time.Now().Add(covDTimeout)); err != nil {
		t.Fatal(err)
	}
	f, err := proto.ReadFrame(client)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if f.Type != proto.TErr || len(f.Payload) == 0 {
		t.Fatalf("reply = %+v, want the temp-directory failure", f)
	}
	client.Close()
	awaitDaemon(t, done)
}

// A published socket must fit the unix path limit; a temp directory that makes
// it too long fails the handshake instead of publishing an unusable path.
func TestReverseHandshakeSocketPathTooLong__ReportsBindError(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", strings.Repeat("d", 80))
	if err != nil {
		t.Skipf("create long temp dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	t.Setenv("TMPDIR", base)

	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&Server{}).ReverseHandshake(server, nil)
	}()
	if err := client.SetReadDeadline(time.Now().Add(covDTimeout)); err != nil {
		t.Fatal(err)
	}
	f, err := proto.ReadFrame(client)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if f.Type != proto.TErr || len(f.Payload) == 0 {
		t.Fatalf("reply = %+v, want the bind failure", f)
	}
	client.Close()
	awaitDaemon(t, done)
}

// covDReverseFailWriteConn fails every write, which is a client that hung up
// while the daemon was still publishing its socket.
type covDReverseFailWriteConn struct {
	net.Conn
	mu    sync.Mutex
	after int
}

func (c *covDReverseFailWriteConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.after <= 0 {
		c.mu.Unlock()
		return 0, os.ErrClosed
	}
	c.after--
	c.mu.Unlock()
	return c.Conn.Write(p)
}

// If the published socket path cannot be written, the handshake gives up and
// cleans up the directory it created.
func TestReverseHandshakeReadyWriteFailure__Returns(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	wrapped := &covDReverseFailWriteConn{Conn: server}
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&Server{}).ReverseHandshake(wrapped, nil)
	}()
	awaitDaemon(t, done)
}

// A cancel for a call the daemon does not know leaves the channel serving, and
// a cancel for a live call closes that stub's connection.
func TestReverseHandshakeCancel__ClosesLiveCallAndKeepsChannel(t *testing.T) {
	channel, socket, stop := handshake(t)
	defer stop()

	covDReverseHandshakeFrame(t, channel, proto.TLocalCancel, covDReverseIDBody(999))

	first := covDReverseStubExec(t, socket, &proto.ExecReq{Target: "/bin/cat", Argv: []string{"/bin/cat"}})
	firstID := covDReverseNextExec(t, channel)

	covDReverseHandshakeFrame(t, channel, proto.TLocalCancel, covDReverseIDBody(firstID))
	first.SetReadDeadline(time.Now().Add(covDTimeout))
	if _, err := proto.ReadFrame(first); err == nil {
		t.Fatal("a canceled call kept its stub connection open")
	}

	second := covDReverseStubExec(t, socket, &proto.ExecReq{Target: "/bin/true", Argv: []string{"/bin/true"}})
	secondID := covDReverseNextExec(t, channel)
	body := append(covDReverseIDBody(secondID), proto.TExit)
	body = append(body, proto.ExitPayload(0)...)
	covDReverseHandshakeFrame(t, channel, proto.TLocalData, body)
	reply := covDReverseStubReadFrame(t, second)
	if reply.Type != proto.TExit {
		t.Fatalf("reply = %#x, want TExit", reply.Type)
	}
}

// covDReverseServeConn opens a reverse channel through ServeConn so the
// daemon's own connection teardown is part of what the test observes.
func covDReverseServeConn(t *testing.T) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&Server{Logf: func(string, ...any) {}}).ServeConn(server)
	}()
	t.Cleanup(func() {
		client.Close()
		awaitDaemon(t, done)
	})
	// Write the empty-payload opening frame as one buffer: a split write would
	// leave a zero-length write pending on the pipe until the peer's next read,
	// which the handshake never performs.
	var hello [5]byte
	binary.BigEndian.PutUint32(hello[:4], 0)
	hello[4] = proto.THello
	if _, err := client.Write(hello[:]); err != nil {
		t.Fatal(err)
	}
	if f := covDReadFrame(t, client); f.Type != proto.TReady {
		t.Fatalf("handshake reply = %#x, want TReady", f.Type)
	}
	return client
}

// A frame that cannot belong to a call ends the channel transport, so the
// daemon stops waiting on a peer that does not speak the protocol.
func TestReverseHandshakeMalformedFrames__CloseTransport(t *testing.T) {
	cases := []struct {
		name    string
		typ     byte
		payload []byte
	}{
		{"short cancel", proto.TLocalCancel, []byte{1}},
		{"short data", proto.TLocalData, []byte{1, 2, 3, 4}},
		{"unexpected type", proto.TStdout, []byte("not a channel frame")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			channel := covDReverseServeConn(t)
			// The daemon may reject the frame and close the pipe before the
			// payload is fully written; only that closed-transport error is
			// tolerated. A timeout or any other write failure is not evidence
			// of a closed transport, and the read below only accepts the EOF
			// the daemon's own teardown produces while this side stays open.
			if err := channel.SetWriteDeadline(time.Now().Add(covDTimeout)); err != nil {
				t.Fatal(err)
			}
			if err := proto.WriteFrame(channel, tc.typ, tc.payload); err != nil && !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("write malformed frame: %v", err)
			}
			channel.SetReadDeadline(time.Now().Add(covDTimeout))
			if _, err := proto.ReadFrame(channel); !errors.Is(err, io.EOF) {
				t.Fatalf("read after a malformed frame = %v, want the daemon closing the transport", err)
			}
		})
	}
}

// Data for an unknown call is ignored, and an oversized stdio frame closes only
// the call it belongs to.
func TestReverseHandshakeUnknownAndOversizedData__KeepChannelServing(t *testing.T) {
	channel, socket, stop := handshake(t)
	defer stop()

	covDReverseHandshakeFrame(t, channel, proto.TLocalData, append(covDReverseIDBody(77), proto.TStdin))

	first := covDReverseStubExec(t, socket, &proto.ExecReq{Target: "/bin/cat", Argv: []string{"/bin/cat"}})
	firstID := covDReverseNextExec(t, channel)

	oversized := append(covDReverseIDBody(firstID), proto.TStdin)
	oversized = append(oversized, make([]byte, 64<<10+1)...)
	covDReverseHandshakeFrame(t, channel, proto.TLocalData, oversized)
	first.SetReadDeadline(time.Now().Add(covDTimeout))
	if _, err := proto.ReadFrame(first); err == nil {
		t.Fatal("an oversized frame did not close its call")
	}

	second := covDReverseStubExec(t, socket, &proto.ExecReq{Target: "/bin/true", Argv: []string{"/bin/true"}})
	secondID := covDReverseNextExec(t, channel)
	body := append(covDReverseIDBody(secondID), proto.TExit)
	body = append(body, proto.ExitPayload(0)...)
	covDReverseHandshakeFrame(t, channel, proto.TLocalData, body)
	if reply := covDReverseStubReadFrame(t, second); reply.Type != proto.TExit {
		t.Fatalf("reply = %#x, want TExit", reply.Type)
	}
}

// A stub whose first frame is not a decodable exec request is told so and gets
// the protocol error status.
func TestReverseStubBadExecRequest__AnswersErrorAnd126(t *testing.T) {
	_, socket, stop := handshake(t)
	defer stop()

	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := proto.WriteFrame(conn, proto.TExec, []byte{0xfe}); err != nil {
		t.Fatal(err)
	}
	if f := covDReverseStubReadFrame(t, conn); f.Type != proto.TErr || len(f.Payload) == 0 {
		t.Fatalf("first reply = %+v, want the decode error", f)
	}
	if f := covDReverseStubReadFrame(t, conn); f.Type != proto.TExit || proto.ParseExit(f.Payload) != 126 {
		t.Fatalf("second reply = %+v, want exit 126", f)
	}
}

// A stub frame that is not stdin or a signal ends that stub's session; the
// daemon tells the channel to cancel the call.
func TestReverseStubUnexpectedFrame__EndsCall(t *testing.T) {
	channel, socket, stop := handshake(t)
	defer stop()

	stub := covDReverseStubExec(t, socket, &proto.ExecReq{Target: "/bin/cat", Argv: []string{"/bin/cat"}})
	id := covDReverseCallID(t, covDReadFrame(t, channel))
	if err := proto.WriteFrame(stub, proto.TStdout, []byte("unexpected")); err != nil {
		t.Fatal(err)
	}
	cancel := covDReadFrame(t, channel)
	if cancel.Type != proto.TLocalCancel || binary.BigEndian.Uint32(cancel.Payload) != id {
		t.Fatalf("channel frame = %+v, want a cancel for call %d", cancel, id)
	}
	stub.SetReadDeadline(time.Now().Add(covDTimeout))
	if _, err := proto.ReadFrame(stub); err == nil {
		t.Fatal("the stub connection stayed open after the call ended")
	}
}

// A stdin frame above the relay limit ends the call instead of letting one peer
// inject unbounded buffered data.
func TestReverseStubOversizedStdin__EndsCall(t *testing.T) {
	channel, socket, stop := handshake(t)
	defer stop()

	stub := covDReverseStubExec(t, socket, &proto.ExecReq{Target: "/bin/cat", Argv: []string{"/bin/cat"}})
	id := covDReverseCallID(t, covDReadFrame(t, channel))
	if err := proto.WriteFrame(stub, proto.TStdin, make([]byte, 64<<10+1)); err != nil {
		t.Fatal(err)
	}
	cancel := covDReadFrame(t, channel)
	if cancel.Type != proto.TLocalCancel || binary.BigEndian.Uint32(cancel.Payload) != id {
		t.Fatalf("channel frame = %+v, want a cancel for call %d", cancel, id)
	}
}

// The stub's exit frame is forwarded and ends the call, so both ends see the
// command finish.
func TestReverseStubExitFrame__EndsCall(t *testing.T) {
	channel, socket, stop := handshake(t)
	defer stop()

	stub := covDReverseStubExec(t, socket, &proto.ExecReq{Target: "/bin/true", Argv: []string{"/bin/true"}})
	id := covDReverseCallID(t, covDReadFrame(t, channel))

	body := append(covDReverseIDBody(id), proto.TExit)
	body = append(body, proto.ExitPayload(0)...)
	covDReverseHandshakeFrame(t, channel, proto.TLocalData, body)
	reply := covDReverseStubReadFrame(t, stub)
	if reply.Type != proto.TExit || proto.ParseExit(reply.Payload) != 0 {
		t.Fatalf("stub reply = %+v, want exit 0", reply)
	}
	stub.SetReadDeadline(time.Now().Add(covDTimeout))
	for {
		if _, err := proto.ReadFrame(stub); err != nil {
			break
		}
	}
}

// The daemon serves at most 32 concurrent stub calls; the next stub is refused
// rather than growing the table without bound.
func TestReverseHandshakeCallLimit__RefusesExtraStubs(t *testing.T) {
	channel, socket, stop := handshake(t)
	defer stop()

	const limit = 32
	stubs := make([]net.Conn, 0, limit)
	for range limit {
		stub, err := net.Dial("unix", socket)
		if err != nil {
			t.Fatalf("dial stub %d: %v", len(stubs), err)
		}
		stubs = append(stubs, stub)
		t.Cleanup(func() { stub.Close() })
		if err := proto.WriteFrame(stub, proto.TExec, (&proto.ExecReq{Target: "/bin/cat", Argv: []string{"/bin/cat"}}).Encode()); err != nil {
			t.Fatalf("write stub request: %v", err)
		}
		covDReverseCallID(t, covDReadFrame(t, channel))
	}

	extra, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatalf("dial extra stub: %v", err)
	}
	t.Cleanup(func() { extra.Close() })
	_ = proto.WriteFrame(extra, proto.TExec, (&proto.ExecReq{Target: "/bin/true", Argv: []string{"/bin/true"}}).Encode())
	extra.SetReadDeadline(time.Now().Add(covDTimeout))
	if _, err := proto.ReadFrame(extra); err == nil {
		t.Fatal("a stub beyond the call limit was served")
	}
}

// A stub whose relayed request cannot be written to the channel is closed, and
// the daemon does not keep its call.
func TestReverseStubChannelWriteFailure__ClosesStub(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	// TReady is written as a header and a payload; allow exactly those two
	// writes so relaying the first call fails.
	wrapped := &covDReverseFailWriteConn{Conn: server, after: 2}
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&Server{}).ReverseHandshake(wrapped, nil)
	}()
	if err := client.SetReadDeadline(time.Now().Add(covDTimeout)); err != nil {
		t.Fatal(err)
	}
	ready, err := proto.ReadFrame(client)
	if err != nil {
		t.Fatalf("read handshake reply: %v", err)
	}
	if ready.Type != proto.TReady {
		t.Fatalf("handshake reply = %#x, want TReady", ready.Type)
	}

	stub, err := net.Dial("unix", string(ready.Payload))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stub.Close() })
	if err := proto.WriteFrame(stub, proto.TExec, (&proto.ExecReq{Target: "/bin/true", Argv: []string{"/bin/true"}}).Encode()); err != nil {
		t.Fatal(err)
	}
	stub.SetReadDeadline(time.Now().Add(covDTimeout))
	if _, err := proto.ReadFrame(stub); err == nil {
		t.Fatal("a stub whose request could not be relayed stayed open")
	}
	client.Close()
	awaitDaemon(t, done)
}

// A stdin frame that cannot be relayed ends the stub, since the channel can no
// longer carry that call's data.
func TestReverseStubChannelWriteFailureDuringStdin__ClosesStub(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	// The handshake and the relayed exec request each use two writes; the
	// stdin relay that follows must fail.
	wrapped := &covDReverseFailWriteConn{Conn: server, after: 4}
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&Server{}).ReverseHandshake(wrapped, nil)
	}()
	if err := client.SetReadDeadline(time.Now().Add(covDTimeout)); err != nil {
		t.Fatal(err)
	}
	ready, err := proto.ReadFrame(client)
	if err != nil || ready.Type != proto.TReady {
		t.Fatalf("handshake reply = (%+v, %v), want TReady", ready, err)
	}
	stub, err := net.Dial("unix", string(ready.Payload))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stub.Close() })
	if err := proto.WriteFrame(stub, proto.TExec, (&proto.ExecReq{Target: "/bin/cat", Argv: []string{"/bin/cat"}}).Encode()); err != nil {
		t.Fatal(err)
	}
	if f := covDReadFrame(t, client); f.Type != proto.TExecLocal {
		t.Fatalf("relayed frame = %#x, want TExecLocal", f.Type)
	}
	if err := proto.WriteFrame(stub, proto.TStdin, []byte("input")); err != nil {
		t.Fatal(err)
	}
	stub.SetReadDeadline(time.Now().Add(covDTimeout))
	if _, err := proto.ReadFrame(stub); err == nil {
		t.Fatal("a stub whose stdin could not be relayed stayed open")
	}
	client.Close()
	awaitDaemon(t, done)
}

// A stub that opens with anything other than an exec request is closed without
// a relayed call, so a client cannot use the socket for another protocol.
func TestReverseStubNonExecOpeningFrame__ClosesStub(t *testing.T) {
	_, socket, stop := handshake(t)
	defer stop()

	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := proto.WriteFrame(conn, proto.TStdout, []byte("not an exec request")); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(covDTimeout))
	if _, err := proto.ReadFrame(conn); err == nil {
		t.Fatal("a stub that did not ask for exec stayed open")
	}
}
