package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rsbx/internal/daemon"
)

func TestDaemonMainHelper(t *testing.T) {
	mode := os.Getenv("RSBX_TEST_RSBXD_MAIN")
	if mode == "" {
		return
	}
	switch mode {
	case "version":
		os.Args = []string{"rsbxd", "-version"}
	case "stdio":
		os.Args = []string{"rsbxd", "-stdio"}
	case "serve":
		args := []string{"rsbxd", "-socket", os.Getenv("RSBX_TEST_RSBXD_SOCKET")}
		if control := os.Getenv("RSBX_TEST_RSBXD_CONTROL"); control != "" {
			args = append(args, "-control", control)
		}
		os.Args = args
	case "listen-without-ca":
		os.Args = []string{"rsbxd", "-listen", "127.0.0.1:0"}
	default:
		t.Fatalf("unknown helper mode %q", mode)
	}
	main()
	// The daemon's non-looping modes are served by returning from main. Exiting
	// here keeps the child a real command (status 0) and lets the coverage
	// runtime flush counters, which a plain return through testing does not.
	os.Exit(0)
}

// TestDaemonHandoverProbeHelper answers a handover probe the same way the real
// rsbxd binary does, so a wrapper script can present the test binary as a
// candidate artifact.
func TestDaemonHandoverProbeHelper(t *testing.T) {
	if os.Getenv("RSBX_TEST_RSBXD_PROBE") == "" {
		return
	}
	os.Args = []string{"rsbxd", "-handover-probe"}
	main()
	os.Exit(0)
}

func rsbxTestDaemonHelper(ctx context.Context, t *testing.T, mode string, extraEnv ...string) *exec.Cmd {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestDaemonMainHelper$")
	cmd.Env = append(os.Environ(), "RSBX_TEST_RSBXD_MAIN="+mode)
	cmd.Env = append(cmd.Env, extraEnv...)
	cmd.Dir = t.TempDir()
	return cmd
}

func rsbxTestShortSocketDir(t *testing.T) string {
	t.Helper()
	// Unix socket paths are limited to 108 bytes, so the socket gets a short
	// directory instead of the test-name-derived temp directory.
	dir, err := os.MkdirTemp("", "rsbxdsock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func TestDaemonMainVersion__PrintsVersionAndExitsZero(t *testing.T) {
	cmd := rsbxTestDaemonHelper(context.Background(), t, "version")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper failed: %v: %s", err, output)
	}
	if want := "rsbxd " + version + "\n"; !bytes.HasPrefix(output, []byte(want)) {
		t.Fatalf("output = %q, want prefix %q", output, want)
	}
}

// A stdio daemon serves exactly one connection and stops when it ends; there
// is no second session to accept.
func TestDaemonStdio__ReturnsAfterStreamEnds(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := rsbxTestDaemonHelper(ctx, t, "stdio")
	cmd.Stdin = strings.NewReader("")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("stdio daemon did not exit cleanly: %v: %s", err, output)
	}
}

// Two daemons on one socket path both accept, only one path exists, and the
// accept loops race for each connection: the second start must be refused.
func TestDaemonSocket__SecondInstanceRefusedWhileFirstServes(t *testing.T) {
	socket := filepath.Join(rsbxTestShortSocketDir(t), "d.sock")

	first := rsbxTestDaemonHelper(context.Background(), t, "serve", "RSBX_TEST_RSBXD_SOCKET="+socket)
	var firstLog bytes.Buffer
	first.Stderr = &firstLog
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	t.Cleanup(func() {
		if !stopped && first.Process != nil {
			first.Process.Kill()
			first.Wait()
		}
	})

	rsbxTestWaitForSocket(t, socket, 0o600)

	second := rsbxTestDaemonHelper(context.Background(), t, "serve", "RSBX_TEST_RSBXD_SOCKET="+socket)
	output, err := second.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("second daemon was not refused: %v: %s", err, output)
	}
	if got := exitErr.ExitCode(); got != 1 {
		t.Fatalf("second daemon exit = %d, want 1: %s", got, output)
	}
	if want := "another rsbxd already serves this socket"; !strings.Contains(string(output), want) {
		t.Fatalf("refusal does not name the running daemon: %q", output)
	}
	// The log is written by the child, so it is only safe to read once the
	// child has been reaped.
	if err := first.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	// A killed daemon always reports a signal exit; the reaped log is what
	// this test is waiting for.
	_ = first.Wait()
	stopped = true
	if !strings.Contains(firstLog.String(), "rsbxd: socket="+socket) {
		t.Fatalf("first daemon never logged its socket: %q", firstLog.String())
	}
}

func rsbxTestWaitForSocket(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		info, err := os.Stat(path)
		if err == nil && info.Mode()&os.ModeSocket != 0 && info.Mode().Perm() == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("socket %s did not appear with mode %v (last error %v)", path, want, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A refused handshake may still have unread bytes queued; closing the socket
// then makes the kernel send RST and discard the TLS alert that carries the
// actual reason. The refused handshake must therefore close without serving.
func TestServeTLSRefusedHandshake__ClosesWithoutServing(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-accepted

	served := make(chan struct{})
	go func() {
		defer close(served)
		serveTLS(&daemon.Server{}, server, &tls.Config{MinVersion: tls.VersionTLS13})
	}()

	// A plaintext line is not a TLS record: the handshake fails immediately,
	// and the server must still drain and close instead of serving the bytes.
	if _, err := client.Write([]byte("GET / HTTP/1.1\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	client.(*net.TCPConn).CloseWrite()

	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("serveTLS did not return after the refused handshake")
	}
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if remaining, err := io.ReadAll(client); err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("reading the closed connection failed: %v", err)
	} else if len(remaining) != 0 {
		t.Fatalf("server replied to a refused handshake: %q", remaining)
	}
}

// A listening daemon is reachable from the network, so it must never run
// without authenticating its clients: a request without a client CA is
// refused before anything is bound.
func TestDaemonListenWithoutClientCA__RefusesBeforeBinding(t *testing.T) {
	cmd := rsbxTestDaemonHelper(context.Background(), t, "listen-without-ca")
	output, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("daemon was not refused: %v: %s", err, output)
	}
	if got := exitErr.ExitCode(); got != 1 {
		t.Fatalf("exit = %d, want 1: %s", got, output)
	}
	if want := "server TLS requires client CA"; !strings.Contains(string(output), want) {
		t.Fatalf("refusal does not explain the missing CA: %q", output)
	}
}

// Without a lock file there is no way to tell whether another daemon already
// serves the socket, so the start is refused instead of racing for the path.
func TestLockInstanceUnopenablePath__Refused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "d.sock.lock")
	lock, err := lockInstance(path)
	if err == nil {
		lock.Close()
		t.Fatal("lockInstance accepted a path it cannot create")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lockInstance error = %v, want a missing-parent error", err)
	}
}

// A socket path that cannot be unlinked and cannot be bound must be reported:
// replacing an occupied path silently would leave callers talking to nothing.
func TestDaemonSocketOccupiedByDirectory__RefusesWithBindError(t *testing.T) {
	socket := filepath.Join(rsbxTestShortSocketDir(t), "d.sock")
	if err := os.Mkdir(socket, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(socket, "stale"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := rsbxTestDaemonHelper(context.Background(), t, "serve", "RSBX_TEST_RSBXD_SOCKET="+socket)
	output, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("daemon was not refused: %v: %s", err, output)
	}
	if got := exitErr.ExitCode(); got != 1 {
		t.Fatalf("exit = %d, want 1: %s", got, output)
	}
	if want := "bind: address already in use"; !strings.Contains(string(output), want) {
		t.Fatalf("refusal does not name the bind failure: %q", output)
	}
}
