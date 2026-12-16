//go:build linux && (amd64 || arm64)

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"rsbx/internal/pty"
	"rsbx/internal/sandbox"
)

// The helper entry is a test-binary subprocess entrypoint. main() refuses and
// exits, so it can only be observed from a child process.
func TestTrampMainHelper(t *testing.T) {
	if os.Getenv("RSBX_TEST_TRAMP_MAIN") == "" {
		return
	}
	os.Args = []string{"rsbx-tramp"}
	main()
}

// The gateway request arrives on the private socket the launcher created
// inside the sandbox. Without one there is nothing to execute, and the
// trampoline must say so instead of running an argv of its own.
func TestTrampMainWithoutGatewayRequest__RefusesWithStatus127(t *testing.T) {
	if _, err := os.Stat(sandbox.GatewayRequestSock); err == nil {
		t.Skipf("%s exists: this test must not attach to a live sandbox", sandbox.GatewayRequestSock)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestTrampMainHelper$")
	cmd.Env = append(os.Environ(), "RSBX_TEST_TRAMP_MAIN=1")
	cmd.Dir = t.TempDir()
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("helper timed out: %s", output)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("helper did not exit: %v: %s", err, output)
	}
	if got := exitErr.ExitCode(); got != 127 {
		t.Fatalf("exit = %d, want 127: %s", got, output)
	}
	if want := "rsbx-tramp: connect to captured gateway request socket: "; !strings.Contains(string(output), want) {
		t.Fatalf("refusal does not name the gateway socket: %q", output)
	}
}

// A gateway whose inherited stdio is missing cannot carry a session, and the
// captured request must keep the redirection instead of pretending a TTY.
func TestGatewayMissingStdio__Refused(t *testing.T) {
	req := ttyTestRequest()
	if _, err := configureGatewayTTY(req, nil, nil); err == nil {
		t.Fatal("missing stdio was accepted")
	} else if !strings.Contains(err.Error(), "missing inherited gateway stdio") {
		t.Fatalf("error = %v, want the missing-stdio refusal", err)
	}
	if req.TTY || req.Rows != 0 || req.Cols != 0 {
		t.Fatalf("refusal left a terminal geometry on the request: %#v", req)
	}
}

// A descriptor that is not a terminal has to be reported, not mistaken for a
// redirected-but-usable toolchain stream.
func TestGatewayUnusableStdio__ReportsInspectionFailure(t *testing.T) {
	closed, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	if _, err := configureGatewayTTY(ttyTestRequest(), closed, closed); err == nil {
		t.Fatal("closed stdio was accepted")
	} else if !strings.Contains(err.Error(), "inspect gateway terminal") {
		t.Fatalf("error = %v, want a terminal inspection failure", err)
	}
}

// A job begun while another proxy's passthrough owns the terminal inherits
// the entry's mode carried by the supervisor, not the raw local mode.
func TestGatewayPTYInsidePassthrough__InheritsEntryMode(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a real pseudo-terminal is not a unit test")
	}
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	entry := &unix.Termios{
		Iflag: unix.ICRNL,
		Oflag: unix.OPOST,
		Cflag: unix.CS8,
		Lflag: unix.ISIG | unix.ICANON | unix.ECHO,
	}
	entry.Cc[unix.VINTR] = 0x18
	if err := pty.Apply(slave, pty.Passthrough(entry)); err != nil {
		t.Fatal(err)
	}
	req := ttyTestRequest()
	req.Termios = pty.Encode(entry)
	if _, err := configureGatewayTTY(req, slave, slave); err != nil {
		t.Fatal(err)
	}
	got, err := pty.Decode(req.Termios)
	if err != nil {
		t.Fatal(err)
	}
	if !pty.SameMode(got, entry) {
		t.Fatalf("job inside a passthrough inherited %+v, want the entry mode %+v", got, entry)
	}
}
