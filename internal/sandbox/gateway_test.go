//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"rsbx/internal/proto"
)

func TestGatewayListenFailure__IsReported(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing", "gateway.sock")
	if server, err := newGatewayServer(missing); err == nil {
		server.Close()
		t.Fatalf("gateway server listened on an unusable path %s", missing)
	}
	blocked := filepath.Join(t.TempDir(), "regular-file")
	if err := os.WriteFile(blocked, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if server, err := newGatewayServer(blocked); err == nil {
		server.Close()
		t.Fatal("gateway server replaced a regular file with a socket")
	}
}

// The gateway client has exactly one address: the launcher-created socket.
// Without a supervisor it reports the missing transport instead of silently
// falling back to argv or /proc.
func TestReadGatewayRequestWithoutSupervisor__IsRefused(t *testing.T) {
	if _, err := os.Stat(GatewayRequestSock); err == nil {
		t.Skipf("a supervisor is serving %s", GatewayRequestSock)
	}
	if _, err := ReadGatewayRequest(); err == nil ||
		!strings.Contains(err.Error(), "connect to captured gateway request socket") {
		t.Fatalf("missing supervisor error = %v", err)
	}
}

func TestReverseToken__IsIndependentCapability(t *testing.T) {
	first, err := reverseToken()
	if err != nil {
		t.Fatal(err)
	}
	second, err := reverseToken()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(first)
	if err != nil || len(raw) != 32 {
		t.Fatalf("token %q is not 32 hex-encoded bytes: %v", first, err)
	}
	if first == second {
		t.Fatal("two sessions received the same reverse capability")
	}
}

// covABridge starts bridgeReverse over an in-memory connection. The pid names
// no process group, so the bridge's cancel step cannot signal this test.
func covABridge(t *testing.T) (client net.Conn, stdinR, stdoutW, stderrW *os.File, status chan int) {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	stdoutR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderrR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	status = make(chan int, 1)
	t.Cleanup(func() {
		outW.Close()
		errW.Close()
		inR.Close()
		clientConn.Close()
	})
	go bridgeReverse(serverConn, reverseResult{
		stdout: stdoutR,
		stderr: stderrR,
		stdin:  inW,
		status: status,
		pid:    1 << 30,
	})
	return clientConn, inR, outW, errW, status
}

// covAReadFrame reads one frame under a deadline so a bridge that failed to
// answer does not hang the test.
func covAReadFrame(t *testing.T, conn net.Conn) (proto.Frame, error) {
	t.Helper()
	// A stream the peer already tore down rejects the deadline itself; the
	// read that follows reports the real cause.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	return proto.ReadFrame(conn)
}

func TestBridgeReverse__RelaysStdinOutputAndExit(t *testing.T) {
	client, stdinR, stdoutW, stderrW, status := covABridge(t)
	if err := client.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := proto.WriteFrame(client, proto.TStdin, []byte("input-bytes")); err != nil {
		t.Fatal(err)
	}
	gotInput := make(chan string, 1)
	go func() {
		buf := make([]byte, len("input-bytes"))
		n, _ := stdinR.Read(buf)
		gotInput <- string(buf[:n])
	}()
	select {
	case got := <-gotInput:
		if got != "input-bytes" {
			t.Fatalf("stdin relay = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stdin bytes never reached the child")
	}
	// An unsupported-but-ignorable frame must not cancel the stream.
	if err := proto.WriteFrame(client, proto.TWinch, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := stdoutW.WriteString("out\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := stderrW.WriteString("err\n"); err != nil {
		t.Fatal(err)
	}
	stdoutW.Close()
	stderrW.Close()
	status <- 7

	sawStdout, sawStderr := false, false
	for {
		frame, err := covAReadFrame(t, client)
		if err != nil {
			t.Fatalf("closed before the exit frame: %v", err)
		}
		switch frame.Type {
		case proto.TStdout:
			sawStdout = sawStdout || string(frame.Payload) == "out\n"
		case proto.TStderr:
			sawStderr = sawStderr || string(frame.Payload) == "err\n"
		case proto.TExit:
			if !sawStdout || !sawStderr {
				t.Fatalf("exit before output: stdout=%v stderr=%v", sawStdout, sawStderr)
			}
			if !bytes.Equal(frame.Payload, proto.ExitPayload(7)) {
				t.Fatalf("exit payload = %x, want %x", frame.Payload, proto.ExitPayload(7))
			}
			return
		}
	}
}

// The frame protocol is a trust boundary: a malformed stdin, signal or frame
// type tears the stream down instead of reaching the child.
func TestBridgeReverseMalformedFrames__CancelTheStream(t *testing.T) {
	signal := func(value uint32) []byte {
		var payload [4]byte
		binary.BigEndian.PutUint32(payload[:], value)
		return payload[:]
	}
	for _, tc := range []struct {
		name  string
		write func(net.Conn) error
	}{
		{"unknown_frame_type", func(c net.Conn) error { return proto.WriteFrame(c, 0x7f, nil) }},
		{"short_signal", func(c net.Conn) error { return proto.WriteFrame(c, proto.TSig, []byte{0, 0, 1}) }},
		{"zero_signal", func(c net.Conn) error { return proto.WriteFrame(c, proto.TSig, signal(0)) }},
		{"signal_above_sixty_four", func(c net.Conn) error { return proto.WriteFrame(c, proto.TSig, signal(65)) }},
		{"oversized_stdin", func(c net.Conn) error {
			return proto.WriteFrame(c, proto.TStdin, make([]byte, 64<<10+1))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, _, _, _, status := covABridge(t)
			if err := client.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			// A malformed frame may cancel the stream before the write
			// completes, so the write error is part of the same refusal.
			_ = tc.write(client)
			if frame, err := covAReadFrame(t, client); err == nil {
				t.Fatalf("stream survived a malformed frame with %#x", frame.Type)
			}
			// Unblock the bridge so its goroutines are reaped.
			select {
			case status <- 0:
			default:
			}
		})
	}
}

// A stream that presents the session capability still has to send exactly one
// exec request. Any other frame, an unreadable request or an oversized
// payload ends the stream without a reply, so a buggy stub cannot use the
// channel for anything else.
func TestReverseListenerInvalidExecFrame__ClosesStream(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("a", 64)
	server := newReverseListener(listener, token, make(chan reverseJob, 1))
	defer server.Close()
	oversized := make([]byte, 1<<20+1)
	for _, tc := range []struct {
		name  string
		frame byte
		body  []byte
	}{
		{"wrong_frame_type", proto.TStdout, []byte("not an exec request")},
		{"undecodable_exec_request", proto.TExec, []byte("not a request")},
		{"oversized_exec_request", proto.TExec, oversized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", listener.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(conn, token); err != nil {
				t.Fatal(err)
			}
			if err := proto.WriteFrame(conn, tc.frame, tc.body); err != nil {
				t.Fatal(err)
			}
			if _, err := covAReadFrame(t, conn); err == nil {
				t.Fatalf("stream answered a %s frame", tc.name)
			}
		})
	}
}

func TestRunLocalWithoutDaemon__ReportsDialFailure(t *testing.T) {
	client := &ReverseClient{Address: "127.0.0.1:0", Token: strings.Repeat("a", 64)}
	if err := client.RunLocal(context.Background(), &proto.ExecReq{Target: "/bin/sh", Argv: []string{"sh"}}, nil); err == nil {
		t.Fatal("dial to a service port zero succeeded")
	}
}

// A signal frame that names a real process group is forwarded; the child
// traps it, records the fact by exiting with its own status, and the bridge
// still delivers that status as the exit frame.
func TestBridgeReverseSignal__IsForwardedToChild(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns a child process")
	}
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdoutR.Close()
	defer stdoutW.Close()
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stderrR.Close()
	defer stderrW.Close()
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdinW.Close()
	defer stdinR.Close()

	// The trap is installed before "ready" is printed, so receiving that
	// output proves the signal will be observed.
	child := exec.Command("/bin/sh", "-c",
		"trap 'exit 42' USR1; echo ready; while :; do sleep 0.02; done")
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	child.Stdout, child.Stderr, child.Stdin = stdoutW, stderrW, stdinR
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer child.Process.Kill()
	// Only the child keeps the output pipes now: its exit ends the bridge's
	// readers, which is what releases the exit frame.
	stdoutW.Close()
	stderrW.Close()
	stdinR.Close()
	status := make(chan int, 1)
	go func() {
		err := child.Wait()
		code := 0
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitCode(unix.WaitStatus(exitErr.Sys().(syscall.WaitStatus)))
		}
		status <- code
	}()
	go bridgeReverse(serverConn, reverseResult{
		stdout: stdoutR,
		stderr: stderrR,
		stdin:  stdinW,
		status: status,
		pid:    child.Process.Pid,
	})
	if err := clientConn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for {
		frame, err := covAReadFrame(t, clientConn)
		if err != nil {
			t.Fatalf("bridge closed before output: %v", err)
		}
		if frame.Type == proto.TStdout && strings.Contains(string(frame.Payload), "ready") {
			break
		}
	}
	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], uint32(syscall.SIGUSR1))
	if err := proto.WriteFrame(clientConn, proto.TSig, payload[:]); err != nil {
		t.Fatal(err)
	}
	for {
		frame, err := covAReadFrame(t, clientConn)
		if err != nil {
			t.Fatalf("bridge closed before the exit frame: %v", err)
		}
		if frame.Type != proto.TExit {
			continue
		}
		if !bytes.Equal(frame.Payload, proto.ExitPayload(42)) {
			t.Fatalf("exit payload = %x, want the trapped status 42", frame.Payload)
		}
		return
	}
}
