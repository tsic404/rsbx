package daemon

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"rsbx/internal/proto"
	"rsbx/internal/pty"
)

// TestTTYTermiosProbe is a subprocess entry point for
// TestExecTTYTerminalMode__ChildStartsWithRequestedSettings. It reports the
// mode of its own terminal as a hex-encoded pty encoding.
func TestTTYTermiosProbe(t *testing.T) {
	if len(os.Args) == 0 || os.Args[len(os.Args)-1] != "--rsbx-test-termios" {
		return
	}
	mode, err := unix.IoctlGetTermios(0, unix.TCGETS)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("MODE", hex.EncodeToString(pty.Encode(mode)))
	os.Exit(0)
}

// A malformed terminal mode is a bad request, not a run with a default
// terminal: the daemon answers before it allocates a pty or starts anything.
func TestExecTTYMalformedTerminalMode__FailsBeforeChild(t *testing.T) {
	frames, err := runClient(t, &proto.ExecReq{
		Target:  "/bin/true",
		Argv:    []string{"/bin/true"},
		TTY:     true,
		Termios: []byte{1, 2, 3},
	}, nil)
	if err != nil {
		t.Fatalf("session error: %v", err)
	}
	if !frameType(frames, proto.TErr) {
		t.Fatalf("no TErr for a malformed terminal mode: %v", frames)
	}
	code, ok := exitStatus(frames)
	if !ok || code != 127 {
		t.Fatalf("exit = %d (found=%v), want 127", code, ok)
	}
}

// The remote pty starts with the mode the initiator provided before the local
// passthrough, so ISIG and the interrupt character are already in force when
// the child reads its terminal.
func TestExecTTYTerminalMode__ChildStartsWithRequestedSettings(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a real pseudo-terminal is not a unit test")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	want := &unix.Termios{
		Iflag: 0,
		Oflag: unix.OPOST,
		Cflag: unix.CS8 | unix.CREAD,
		Lflag: unix.ISIG | unix.ICANON | unix.ECHO,
	}
	want.Cc[unix.VINTR] = 0x18

	frames, err := runClient(t, &proto.ExecReq{
		Target:  exe,
		Argv:    []string{exe, "-test.run=TestTTYTermiosProbe", "--", "--rsbx-test-termios"},
		TTY:     true,
		Rows:    24,
		Cols:    80,
		Termios: pty.Encode(want),
	}, nil)
	if err != nil {
		t.Fatalf("session error: %v", err)
	}
	var output strings.Builder
	for _, frame := range frames {
		if frame.Type == proto.TTty {
			output.Write(frame.Payload)
		}
	}
	line := ""
	for _, row := range strings.Split(strings.TrimSpace(output.String()), "\n") {
		if strings.HasPrefix(strings.TrimSpace(row), "MODE ") {
			line = strings.TrimPrefix(strings.TrimSpace(row), "MODE ")
		}
	}
	body, err := hex.DecodeString(line)
	if err != nil {
		t.Fatalf("child did not report a mode: %v (output %q)", err, output.String())
	}
	got, err := pty.Decode(body)
	if err != nil {
		t.Fatal(err)
	}
	if got.Lflag&unix.ISIG == 0 {
		t.Fatalf("child terminal has ISIG off, want the inherited setting: lflag=%#x", got.Lflag)
	}
	if got.Cc[unix.VINTR] != 0x18 {
		t.Fatalf("child interrupt character = %#x, want the inherited %#x", got.Cc[unix.VINTR], want.Cc[unix.VINTR])
	}
	if got.Iflag&unix.ICRNL != 0 {
		t.Fatalf("child terminal still translates CR: iflag=%#x", got.Iflag)
	}
	code, ok := exitStatus(frames)
	if !ok || code != 0 {
		t.Fatalf("probe exit = %d (found=%v), want 0", code, ok)
	}
}

// TestTTYInterruptProbe reports every delivery its inherited terminal mode
// produces, then a summary, so a test can tell one owner from two. Bytes still
// queued in canonical mode are drained after the settle window: the line
// discipline holds a partial line back until a newline, so a byte left behind
// by a regression that also signalled would otherwise be invisible.
func TestTTYInterruptProbe(t *testing.T) {
	if len(os.Args) == 0 || os.Args[len(os.Args)-1] != "--rsbx-test-interrupt" {
		return
	}
	var signals, bytes, queued atomic.Int32
	sigc := make(chan os.Signal, 8)
	signal.Notify(sigc, syscall.SIGINT, syscall.SIGQUIT)
	go func() {
		for range sigc {
			signals.Add(1)
		}
	}()
	fd := int(os.Stdin.Fd())
	fmt.Println("READY")
	// Finish after the first delivery plus a settle window, not after a fixed
	// duration: on a loaded machine a fixed window can report "nothing" and
	// hide a missing delivery.
	deadline := time.Now().Add(2 * time.Second)
	for signals.Load()+bytes.Load() == 0 && time.Now().Before(deadline) {
		if readAvailable(fd, 20*time.Millisecond) {
			bytes.Add(1)
		}
	}
	for settle := time.Now().Add(200 * time.Millisecond); time.Now().Before(settle); {
		if readAvailable(fd, 20*time.Millisecond) {
			bytes.Add(1)
		}
	}
	queued.Add(int32(drainCanonical(fd)))
	fmt.Printf("DONE signals=%d bytes=%d queued=%d\n", signals.Load(), bytes.Load(), queued.Load())
	os.Exit(0)
}

// readAvailable reports whether one byte was readable within timeout.
func readAvailable(fd int, timeout time.Duration) bool {
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	if ready, err := unix.Poll(poll, int(timeout.Milliseconds())); err != nil || ready == 0 {
		return false
	}
	var buf [1]byte
	n, err := unix.Read(fd, buf[:])
	return n == 1 && err == nil
}

// drainCanonical makes a partial canonical line readable and counts it. The
// line discipline holds such a line back until a newline the injected key never
// sends, so leaving it queued is only observable by taking the queue out of
// canonical mode.
func drainCanonical(fd int) int {
	mode, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil || mode.Lflag&unix.ICANON == 0 {
		return 0
	}
	raw := *mode
	raw.Lflag &^= unix.ICANON
	raw.Cc[unix.VMIN] = 0
	raw.Cc[unix.VTIME] = 0
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &raw); err != nil {
		return 0
	}
	defer unix.IoctlSetTermios(fd, unix.TCSETS, mode)
	total := 0
	buf := make([]byte, 64)
	for {
		n, err := unix.Read(fd, buf)
		if n <= 0 || err != nil {
			return total
		}
		total += n
	}
}

// interruptProbeResult is what the probe reported about one keypress. queued
// counts bytes a canonical queue held back from the probe's own reads.
type interruptProbeResult struct {
	output  string
	signals int
	bytes   int
	queued  int
	exit    int
}

// runInterruptProbe drives one TTY session: it injects the interrupt byte only
// after the command announced READY, so the byte is certainly processed under
// the inherited mode, and it counts every signal and byte the command reported.
func runInterruptProbe(t *testing.T, mode *unix.Termios) interruptProbeResult {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c, d := net.Pipe()
	defer c.Close()
	t.Cleanup(func() { d.Close() })
	req := &proto.ExecReq{
		Target:  exe,
		Argv:    []string{exe, "-test.run=TestTTYInterruptProbe", "--", "--rsbx-test-interrupt"},
		TTY:     true,
		Rows:    24,
		Cols:    80,
		Termios: pty.Encode(mode),
	}
	go func() {
		_ = proto.WriteFrame(d, proto.TExec, req.Encode())
	}()
	served := make(chan struct{})
	go func() {
		defer close(served)
		(&Server{}).ServeConn(c)
	}()
	var result interruptProbeResult
	var output strings.Builder
	injected := false
	deadline := time.After(20 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatalf("session did not exit; output so far %q", output.String())
		default:
		}
		f, err := proto.ReadFrame(d)
		if err != nil {
			t.Fatalf("read frame: %v; output so far %q", err, output.String())
		}
		switch f.Type {
		case proto.TTty:
			output.Write(f.Payload)
			if !injected && strings.Contains(output.String(), "READY") {
				// The command is waiting for the key now: no sleep stands in
				// for readiness.
				if err := proto.WriteFrame(d, proto.TTty, []byte{0x03}); err != nil {
					t.Fatalf("inject interrupt byte: %v", err)
				}
				injected = true
			}
		case proto.TExit:
			result.exit = proto.ParseExit(f.Payload)
			result.output = output.String()
			<-served
			for _, line := range strings.Split(result.output, "\n") {
				// The pty echoes the interrupt byte before the summary, so the
				// summary is searched for, not anchored.
				at := strings.Index(line, "DONE signals=")
				if at < 0 {
					continue
				}
				if _, err := fmt.Sscanf(line[at:], "DONE signals=%d bytes=%d queued=%d", &result.signals, &result.bytes, &result.queued); err == nil {
					break
				}
			}
			if !injected {
				t.Fatalf("command never reported readiness: %q", result.output)
			}
			return result
		}
	}
}

// The remote line discipline owns the interrupt byte: with the initiator's
// ISIG and interrupt character inherited, writing the interrupt byte to the
// remote pty delivers exactly one SIGINT to the remote foreground group, the
// command never reads it, and the command still completes normally. When the
// request turns ISIG off, the same byte is delivered to the command as data,
// no signal is raised, and no byte is lost.
func TestExecTTYInterruptByte__RemoteLineDisciplineOwnsTheSignal(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a real pseudo-terminal is not a unit test")
	}
	cases := []struct {
		name        string
		mode        func() *unix.Termios
		wantSignals int
		wantBytes   int
	}{
		{"isig-on__one-signal-and-no-byte", func() *unix.Termios {
			mode := &unix.Termios{Iflag: 0, Oflag: unix.OPOST, Cflag: unix.CS8 | unix.CREAD, Lflag: unix.ECHO | unix.ISIG | unix.ICANON}
			mode.Cc[unix.VINTR] = 0x03
			return mode
		}, 1, 0},
		{"isig-off__one-byte-and-no-signal", func() *unix.Termios {
			// The command reads the byte one at a time when the line discipline
			// does not signal: a canonical queue would hold it for a newline
			// that never comes.
			mode := &unix.Termios{Iflag: 0, Oflag: unix.OPOST, Cflag: unix.CS8 | unix.CREAD, Lflag: unix.ECHO}
			mode.Cc[unix.VINTR] = 0x03
			mode.Cc[unix.VMIN] = 1
			mode.Cc[unix.VTIME] = 0
			return mode
		}, 0, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := runInterruptProbe(t, tc.mode())
			// One keypress, one owner: a second signal is a duplicated
			// delivery, and a queued byte is a delivery the mode ruled out.
			if got.signals != tc.wantSignals {
				t.Fatalf("signals = %d, want %d: one keypress had %d owners; output %q", got.signals, tc.wantSignals, got.signals, got.output)
			}
			if got.bytes != tc.wantBytes {
				t.Fatalf("bytes = %d, want %d: the byte was delivered and signalled; output %q", got.bytes, tc.wantBytes, got.output)
			}
			if got.queued != 0 {
				t.Fatalf("queued = %d, want 0: the key was signalled and left in the queue; output %q", got.queued, got.output)
			}
			if got.exit != 0 {
				t.Fatalf("command exit = %d, want 0 after one keypress; output %q", got.exit, got.output)
			}
		})
	}
}
