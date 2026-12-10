package rpc

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"rsbx/internal/proto"
)

// covReverseStartServer exposes serve behind a unix socket in a short temp
// path, which is how the daemon is reached in production.
func covReverseStartServer(t *testing.T, serve func(net.Conn)) Target {
	t.Helper()
	dir, err := os.MkdirTemp("", "rsbx-rev-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "daemon.sock")
	ln, err := net.Listen("unix", socket)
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
				defer conn.Close()
				serve(conn)
			}()
		}
	}()
	t.Cleanup(wg.Wait)
	t.Cleanup(func() { ln.Close() })
	return Target{Socket: socket}
}

// covReverseRunner records the requests it is asked to run and hands the local
// stdio pipe to the test.
type covReverseRunner struct {
	calls  chan *proto.ExecReq
	handle func(req *proto.ExecReq, local net.Conn) error
}

func (r *covReverseRunner) RunLocal(_ context.Context, req *proto.ExecReq, local net.Conn) error {
	if r.calls != nil {
		r.calls <- req
	}
	if r.handle != nil {
		return r.handle(req, local)
	}
	return nil
}

func covReverseExecFrame(id uint32, req *proto.ExecReq) proto.Frame {
	body := make([]byte, 4)
	binary.BigEndian.PutUint32(body, id)
	return proto.Frame{Type: proto.TExecLocal, Payload: append(body, req.Encode()...)}
}

func covReverseDataFrame(id uint32, typ byte, payload []byte) proto.Frame {
	body := make([]byte, 5, 5+len(payload))
	binary.BigEndian.PutUint32(body, id)
	body[4] = typ
	return proto.Frame{Type: proto.TLocalData, Payload: append(body, payload...)}
}

func covReverseCancelFrame(id uint32) proto.Frame {
	body := make([]byte, 4)
	binary.BigEndian.PutUint32(body, id)
	return proto.Frame{Type: proto.TLocalCancel, Payload: body}
}

// covReverseRelayed decodes one relayed TLocalData frame into its call id and
// inner frame.
func covReverseRelayed(t *testing.T, f proto.Frame) (uint32, proto.Frame) {
	t.Helper()
	if f.Type != proto.TLocalData || len(f.Payload) < 5 {
		t.Fatalf("relayed frame = %#x (%d bytes), want TLocalData", f.Type, len(f.Payload))
	}
	return binary.BigEndian.Uint32(f.Payload), proto.Frame{Type: f.Payload[4], Payload: f.Payload[5:]}
}

// Opening a reverse channel publishes the stub socket path the daemon bound;
// closing it ends the transport the daemon sees.
func TestOpenReverse__PublishesStubSocketAndClosesTransport(t *testing.T) {
	const stubSocket = "/tmp/cov-stub/session.sock"
	handshakeSeen := make(chan struct{})
	closed := make(chan struct{})
	target := covReverseStartServer(t, func(conn net.Conn) {
		f, err := proto.ReadFrame(conn)
		if err != nil {
			return
		}
		if f.Type == proto.THello && len(f.Payload) == 0 {
			close(handshakeSeen)
		}
		if proto.WriteFrame(conn, proto.TReady, []byte(stubSocket)) != nil {
			return
		}
		io.Copy(io.Discard, conn)
		close(closed)
	})

	channel, err := OpenReverse(context.Background(), target, &covReverseRunner{})
	if err != nil {
		t.Fatalf("OpenReverse: %v", err)
	}
	<-handshakeSeen
	if channel.StubSocket != stubSocket {
		t.Fatalf("StubSocket = %q, want %q", channel.StubSocket, stubSocket)
	}
	if err := channel.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	awaitRPC(t, closed)
	if err := channel.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

// A daemon that refuses the handshake, answers without a published socket, or
// cannot be dialed at all must fail registration instead of yielding a channel
// that can never carry a command.
func TestOpenReverseRegistrationFailures__ReturnError(t *testing.T) {
	cases := []struct {
		name  string
		serve func(net.Conn)
		want  string
	}{
		{"refused", func(conn net.Conn) {
			proto.ReadFrame(conn)
			proto.WriteFrame(conn, proto.TErr, []byte("reverse not allowed"))
		}, "reverse registration failed"},
		{"no socket", func(conn net.Conn) {
			proto.ReadFrame(conn)
			proto.WriteFrame(conn, proto.TReady, nil)
		}, "reverse registration failed"},
		{"disconnect", func(conn net.Conn) {
			proto.ReadFrame(conn)
		}, "reverse registration failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			channel, err := OpenReverse(context.Background(), covReverseStartServer(t, tc.serve), &covReverseRunner{})
			if err == nil {
				channel.Close()
				t.Fatal("a failed handshake produced a usable channel")
			}
			if channel != nil {
				t.Fatalf("failed handshake returned channel %v", channel)
			}
			if !bytes.Contains([]byte(err.Error()), []byte(tc.want)) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}

	t.Run("dial failure", func(t *testing.T) {
		dir, err := os.MkdirTemp("", "rsbx-rev-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		target := Target{Socket: filepath.Join(dir, "absent.sock")}
		channel, err := OpenReverse(context.Background(), target, &covReverseRunner{})
		if err == nil || channel != nil {
			t.Fatalf("unreachable daemon = (%v, %v), want an error", channel, err)
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("error = %v, want the dial cause", err)
		}
	})

	t.Run("canceled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if channel, err := OpenReverse(ctx, Target{}, &covReverseRunner{}); err == nil || channel != nil {
			t.Fatalf("canceled OpenReverse = (%v, %v), want an error", channel, err)
		}
	})
}

// A stub's request is relayed to the client's runner, whose stdio frames and
// exit status travel back to the stub under the same call id.
func TestReverseChannelExecLocal__RelaysRequestStdioAndExit(t *testing.T) {
	const id = 7
	relayed := make(chan proto.Frame, 16)
	target := covReverseStartServer(t, func(conn net.Conn) {
		if _, err := proto.ReadFrame(conn); err != nil {
			return
		}
		if proto.WriteFrame(conn, proto.TReady, []byte("/tmp/stub")) != nil {
			return
		}
		req := &proto.ExecReq{Target: "/bin/echo", Argv: []string{"/bin/echo", "hi"}}
		frame := covReverseExecFrame(id, req)
		if proto.WriteFrame(conn, frame.Type, frame.Payload) != nil {
			return
		}
		for {
			f, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			relayed <- f
			if f.Type != proto.TLocalData || len(f.Payload) < 5 {
				continue
			}
			if f.Payload[4] == proto.TExit {
				return
			}
		}
	})
	runner := &covReverseRunner{
		calls: make(chan *proto.ExecReq, 1),
		handle: func(_ *proto.ExecReq, local net.Conn) error {
			if err := proto.WriteFrame(local, proto.TStdout, []byte("hello")); err != nil {
				return err
			}
			return proto.WriteFrame(local, proto.TExit, proto.ExitPayload(3))
		},
	}
	channel, err := OpenReverse(context.Background(), target, runner)
	if err != nil {
		t.Fatalf("OpenReverse: %v", err)
	}
	t.Cleanup(func() { channel.Close() })

	req := awaitRPC(t, runner.calls)
	if req.Target != "/bin/echo" || len(req.Argv) != 2 || req.Argv[1] != "hi" {
		t.Fatalf("runner request = %+v, want the relayed /bin/echo hi", req)
	}
	first := awaitRPC(t, relayed)
	gotID, inner := covReverseRelayed(t, first)
	if gotID != id || inner.Type != proto.TStdout || string(inner.Payload) != "hello" {
		t.Fatalf("first relayed frame = (%d, %+v), want stdout hello on call %d", gotID, inner, id)
	}
	second := awaitRPC(t, relayed)
	gotID, inner = covReverseRelayed(t, second)
	if gotID != id || inner.Type != proto.TExit || proto.ParseExit(inner.Payload) != 3 {
		t.Fatalf("second relayed frame = (%d, %+v), want exit 3 on call %d", gotID, inner, id)
	}
}

// A runner failure is reported to the stub as an error frame and a protocol
// error status, so the stub never mistakes it for a successful command.
func TestReverseChannelRunnerFailure__ReportsErrorAnd126(t *testing.T) {
	const id = 9
	relayed := make(chan proto.Frame, 16)
	target := covReverseStartServer(t, func(conn net.Conn) {
		if _, err := proto.ReadFrame(conn); err != nil {
			return
		}
		if proto.WriteFrame(conn, proto.TReady, []byte("/tmp/stub")) != nil {
			return
		}
		frame := covReverseExecFrame(id, &proto.ExecReq{Target: "/bin/true", Argv: []string{"/bin/true"}})
		if proto.WriteFrame(conn, frame.Type, frame.Payload) != nil {
			return
		}
		for {
			f, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			relayed <- f
			if f.Type == proto.TLocalData && len(f.Payload) >= 5 && f.Payload[4] == proto.TExit {
				return
			}
		}
	})
	runner := &covReverseRunner{handle: func(*proto.ExecReq, net.Conn) error { return errors.New("runner failed") }}
	channel, err := OpenReverse(context.Background(), target, runner)
	if err != nil {
		t.Fatalf("OpenReverse: %v", err)
	}
	t.Cleanup(func() { channel.Close() })

	_, errFrame := covReverseRelayed(t, awaitRPC(t, relayed))
	if errFrame.Type != proto.TErr || !bytes.Contains(errFrame.Payload, []byte("runner failed")) {
		t.Fatalf("error frame = %+v, want the runner's failure", errFrame)
	}
	_, exitFrame := covReverseRelayed(t, awaitRPC(t, relayed))
	if exitFrame.Type != proto.TExit || proto.ParseExit(exitFrame.Payload) != 126 {
		t.Fatalf("exit frame = %+v, want 126", exitFrame)
	}
}

// A request that does not decode is answered, not silently dropped: the stub
// gets the decode error and the protocol error status.
func TestReverseChannelBadExecRequest__AnswersErrorAnd126(t *testing.T) {
	const id = 11
	relayed := make(chan proto.Frame, 4)
	target := covReverseStartServer(t, func(conn net.Conn) {
		if _, err := proto.ReadFrame(conn); err != nil {
			return
		}
		if proto.WriteFrame(conn, proto.TReady, []byte("/tmp/stub")) != nil {
			return
		}
		body := make([]byte, 4)
		binary.BigEndian.PutUint32(body, id)
		if proto.WriteFrame(conn, proto.TExecLocal, append(body, 0xfe)) != nil {
			return
		}
		for {
			f, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			relayed <- f
			if f.Type == proto.TLocalData && len(f.Payload) >= 5 && f.Payload[4] == proto.TExit {
				return
			}
		}
	})
	channel, err := OpenReverse(context.Background(), target, &covReverseRunner{})
	if err != nil {
		t.Fatalf("OpenReverse: %v", err)
	}
	t.Cleanup(func() { channel.Close() })

	if _, inner := covReverseRelayed(t, awaitRPC(t, relayed)); inner.Type != proto.TErr || len(inner.Payload) == 0 {
		t.Fatalf("first frame = %+v, want a non-empty error", inner)
	}
	if _, inner := covReverseRelayed(t, awaitRPC(t, relayed)); inner.Type != proto.TExit || proto.ParseExit(inner.Payload) != 126 {
		t.Fatalf("second frame = %+v, want exit 126", inner)
	}
}

// A frame that cannot belong to any call ends the channel instead of leaving a
// half-understood connection open.
func TestReverseChannelMalformedFrames__CloseTransport(t *testing.T) {
	cases := []struct {
		name  string
		frame proto.Frame
	}{
		{"zero id", covReverseDataFrame(0, proto.TStdin, nil)},
		{"short payload", proto.Frame{Type: proto.TLocalData, Payload: []byte{1, 2, 3}}},
		{"short cancel", proto.Frame{Type: proto.TLocalCancel, Payload: []byte{1}}},
		{"unknown type", proto.Frame{Type: proto.TReady, Payload: []byte{1, 2, 3, 4, 5}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sawEOF := make(chan struct{})
			target := covReverseStartServer(t, func(conn net.Conn) {
				if _, err := proto.ReadFrame(conn); err != nil {
					return
				}
				if proto.WriteFrame(conn, proto.TReady, []byte("/tmp/stub")) != nil {
					return
				}
				if proto.WriteFrame(conn, tc.frame.Type, tc.frame.Payload) != nil {
					return
				}
				// serve must give up on the channel and close it.
				if _, err := proto.ReadFrame(conn); err != nil {
					close(sawEOF)
				}
			})
			channel, err := OpenReverse(context.Background(), target, &covReverseRunner{})
			if err != nil {
				t.Fatalf("OpenReverse: %v", err)
			}
			select {
			case <-channel.ctx.Done():
			case <-time.After(rpcLifetimeTimeout):
				t.Fatal("the channel kept serving after a frame that cannot belong to a call")
			}
			if err := channel.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			awaitRPC(t, sawEOF)
		})
	}
}

// Data for a call the channel does not know is ignored; the channel stays
// usable for a later request.
func TestReverseChannelUnknownCallData__IgnoredAndChannelStaysUsable(t *testing.T) {
	called := make(chan *proto.ExecReq, 1)
	target := covReverseStartServer(t, func(conn net.Conn) {
		if _, err := proto.ReadFrame(conn); err != nil {
			return
		}
		if proto.WriteFrame(conn, proto.TReady, []byte("/tmp/stub")) != nil {
			return
		}
		unknown := covReverseDataFrame(41, proto.TStdin, []byte("stray"))
		if proto.WriteFrame(conn, unknown.Type, unknown.Payload) != nil {
			return
		}
		frame := covReverseExecFrame(42, &proto.ExecReq{Target: "/bin/true", Argv: []string{"/bin/true"}})
		if proto.WriteFrame(conn, frame.Type, frame.Payload) != nil {
			return
		}
		for {
			f, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			if f.Type == proto.TLocalData && len(f.Payload) >= 5 && f.Payload[4] == proto.TExit {
				return
			}
		}
	})
	runner := &covReverseRunner{
		calls: called,
		handle: func(_ *proto.ExecReq, local net.Conn) error {
			return proto.WriteFrame(local, proto.TExit, proto.ExitPayload(0))
		},
	}
	channel, err := OpenReverse(context.Background(), target, runner)
	if err != nil {
		t.Fatalf("OpenReverse: %v", err)
	}
	t.Cleanup(func() { channel.Close() })
	if req := awaitRPC(t, called); req.Target != "/bin/true" {
		t.Fatalf("runner request = %+v, want the request that followed the stray data", req)
	}
}

// A cancel for a running call closes its stdio pipe, which is what unblocks a
// runner parked on the command's input.
func TestReverseChannelLocalCancel__InterruptsRunningCall(t *testing.T) {
	second := make(chan struct{})
	gotInput := make(chan struct{})
	readerErr := make(chan error, 1)
	target := covReverseStartServer(t, func(conn net.Conn) {
		if _, err := proto.ReadFrame(conn); err != nil {
			return
		}
		if proto.WriteFrame(conn, proto.TReady, []byte("/tmp/stub")) != nil {
			return
		}
		first := covReverseExecFrame(51, &proto.ExecReq{Target: "/bin/cat", Argv: []string{"/bin/cat"}})
		if proto.WriteFrame(conn, first.Type, first.Payload) != nil {
			return
		}
		input := covReverseDataFrame(51, proto.TStdin, []byte("input"))
		if proto.WriteFrame(conn, input.Type, input.Payload) != nil {
			return
		}
		// The input is relayed by a second goroutine; cancel only once the
		// runner has it, or the cancel could win the race to close the pipe.
		select {
		case <-gotInput:
		case <-time.After(rpcLifetimeTimeout):
			return
		}
		cancel := covReverseCancelFrame(51)
		if proto.WriteFrame(conn, cancel.Type, cancel.Payload) != nil {
			return
		}
		secondExec := covReverseExecFrame(52, &proto.ExecReq{Target: "/bin/true", Argv: []string{"/bin/true"}})
		if proto.WriteFrame(conn, secondExec.Type, secondExec.Payload) != nil {
			return
		}
		for {
			f, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			if f.Type == proto.TLocalData && len(f.Payload) >= 5 && f.Payload[4] == proto.TExit {
				close(second)
				return
			}
		}
	})
	runner := &covReverseRunner{handle: func(req *proto.ExecReq, local net.Conn) error {
		if req.Target == "/bin/cat" {
			f, err := proto.ReadFrame(local)
			if err != nil || f.Type != proto.TStdin || string(f.Payload) != "input" {
				readerErr <- errors.New("runner did not receive the relayed stdin frame")
				return nil
			}
			close(gotInput)
			_, err = proto.ReadFrame(local)
			readerErr <- err
			return nil
		}
		return proto.WriteFrame(local, proto.TExit, proto.ExitPayload(0))
	}}
	channel, err := OpenReverse(context.Background(), target, runner)
	if err != nil {
		t.Fatalf("OpenReverse: %v", err)
	}
	t.Cleanup(func() { channel.Close() })
	if err := awaitRPC(t, readerErr); err == nil {
		t.Fatal("a canceled call left its stdio pipe readable")
	}
	awaitRPC(t, second)
}

// An oversized stdio frame closes the affected call's pipe instead of letting a
// peer buffer arbitrary memory in the relay.
func TestReverseChannelOversizedData__ClosesCallButNotChannel(t *testing.T) {
	readErr := make(chan error, 1)
	second := make(chan struct{})
	target := covReverseStartServer(t, func(conn net.Conn) {
		if _, err := proto.ReadFrame(conn); err != nil {
			return
		}
		if proto.WriteFrame(conn, proto.TReady, []byte("/tmp/stub")) != nil {
			return
		}
		exec := covReverseExecFrame(61, &proto.ExecReq{Target: "/bin/cat", Argv: []string{"/bin/cat"}})
		if proto.WriteFrame(conn, exec.Type, exec.Payload) != nil {
			return
		}
		big := covReverseDataFrame(61, proto.TStdin, make([]byte, 64<<10+1))
		if proto.WriteFrame(conn, big.Type, big.Payload) != nil {
			return
		}
		next := covReverseExecFrame(62, &proto.ExecReq{Target: "/bin/true", Argv: []string{"/bin/true"}})
		if proto.WriteFrame(conn, next.Type, next.Payload) != nil {
			return
		}
		for {
			f, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			if f.Type == proto.TLocalData && len(f.Payload) >= 5 && f.Payload[4] == proto.TExit {
				close(second)
				return
			}
		}
	})
	runner := &covReverseRunner{handle: func(req *proto.ExecReq, local net.Conn) error {
		// Calls are identified by their command, not by arrival order: the
		// oversized caller and the healthy one run concurrently.
		if req.Target == "/bin/cat" {
			_, err := proto.ReadFrame(local)
			readErr <- err
			return nil
		}
		return proto.WriteFrame(local, proto.TExit, proto.ExitPayload(0))
	}}
	channel, err := OpenReverse(context.Background(), target, runner)
	if err != nil {
		t.Fatalf("OpenReverse: %v", err)
	}
	t.Cleanup(func() { channel.Close() })
	if err := awaitRPC(t, readErr); err == nil {
		t.Fatal("the oversized frame did not close the call's pipe")
	}
	awaitRPC(t, second)
}

// RelayFrames is a byte pump: both directions arrive, and closing the context
// tears down both transports.
func TestRelayFrames__CopiesBothDirectionsAndCancelClosesBoth(t *testing.T) {
	first, firstPeer := net.Pipe()
	second, secondPeer := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- RelayFrames(ctx, first, second) }()

	if _, err := firstPeer.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(secondPeer, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("forward direction = (%q, %v)", buf, err)
	}
	if _, err := secondPeer.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(firstPeer, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("reverse direction = (%q, %v)", buf, err)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(rpcLifetimeTimeout):
		t.Fatal("RelayFrames did not return after cancellation")
	}
	if _, err := firstPeer.Read(make([]byte, 1)); err == nil {
		t.Fatal("the first peer stayed open after cancellation")
	}
	if _, err := secondPeer.Read(make([]byte, 1)); err == nil {
		t.Fatal("the second peer stayed open after cancellation")
	}
}

// A peer that closes cleanly ends the pump, which must also close the other
// side so nothing is left waiting on it.
func TestRelayFramesPeerEOF__ClosesBothEndsAndReturnsNil(t *testing.T) {
	first, firstPeer := net.Pipe()
	second, secondPeer := net.Pipe()
	t.Cleanup(func() { firstPeer.Close(); secondPeer.Close() })
	done := make(chan error, 1)
	go func() { done <- RelayFrames(context.Background(), first, second) }()
	secondPeer.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("clean EOF relay = %v, want nil", err)
		}
	case <-time.After(rpcLifetimeTimeout):
		t.Fatal("RelayFrames did not return after a peer EOF")
	}
	if _, err := firstPeer.Read(make([]byte, 1)); err == nil {
		t.Fatal("the other peer stayed open after the relay ended")
	}
}

// A channel frame that cannot be routed ends the reverse channel: the daemon
// stops reading a peer whose framing it cannot trust.
func TestReverseChannelUnroutableFrame__EndsChannel(t *testing.T) {
	cases := []struct {
		name  string
		frame proto.Frame
	}{
		{"short header", proto.Frame{Type: proto.TLocalData, Payload: []byte{1, 2, 3}}},
		{"short call frame", proto.Frame{Type: proto.TLocalData, Payload: []byte{0, 0, 0, 9}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := covReverseStartServer(t, func(conn net.Conn) {
				if _, err := proto.ReadFrame(conn); err != nil {
					return
				}
				if proto.WriteFrame(conn, proto.TReady, []byte("/tmp/stub")) != nil {
					return
				}
				proto.WriteFrame(conn, tc.frame.Type, tc.frame.Payload)
				io.Copy(io.Discard, conn)
			})
			channel, err := OpenReverse(context.Background(), target, &covReverseRunner{})
			if err != nil {
				t.Fatalf("OpenReverse: %v", err)
			}
			select {
			case <-channel.ctx.Done():
			case <-time.After(rpcLifetimeTimeout):
				t.Fatal("the channel kept serving after an unroutable frame")
			}
			channel.Close()
		})
	}
}

// A duplicate call id is refused: the same call cannot be started twice on one
// channel.
func TestReverseChannelDuplicateCallID__EndsChannel(t *testing.T) {
	target := covReverseStartServer(t, func(conn net.Conn) {
		if _, err := proto.ReadFrame(conn); err != nil {
			return
		}
		if proto.WriteFrame(conn, proto.TReady, []byte("/tmp/stub")) != nil {
			return
		}
		req := &proto.ExecReq{Target: "/bin/cat", Argv: []string{"/bin/cat"}}
		frame := covReverseExecFrame(5, req)
		proto.WriteFrame(conn, frame.Type, frame.Payload)
		proto.WriteFrame(conn, frame.Type, frame.Payload)
		io.Copy(io.Discard, conn)
	})
	closed := make(chan struct{})
	runner := &covReverseRunner{handle: func(_ *proto.ExecReq, local net.Conn) error {
		_, err := proto.ReadFrame(local)
		close(closed)
		return err
	}}
	channel, err := OpenReverse(context.Background(), target, runner)
	if err != nil {
		t.Fatalf("OpenReverse: %v", err)
	}
	select {
	case <-channel.ctx.Done():
	case <-time.After(rpcLifetimeTimeout):
		t.Fatal("the channel kept serving a duplicate call id")
	}
	awaitRPC(t, closed)
	channel.Close()
}

// RelayFrames with an already-canceled context still tears both ends down.
func TestRelayFramesAlreadyCanceled__ClosesBoth(t *testing.T) {
	first, firstPeer := net.Pipe()
	second, secondPeer := net.Pipe()
	t.Cleanup(func() { firstPeer.Close(); secondPeer.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() { done <- RelayFrames(ctx, first, second) }()
	select {
	case <-done:
	case <-time.After(rpcLifetimeTimeout):
		t.Fatal("RelayFrames did not return for a canceled context")
	}
	if _, err := firstPeer.Read(make([]byte, 1)); err == nil {
		t.Fatal("the first peer stayed open")
	}
	if _, err := secondPeer.Read(make([]byte, 1)); err == nil {
		t.Fatal("the second peer stayed open")
	}
}
