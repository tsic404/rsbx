package pty

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// interruptProbeSettle is how long the probe keeps watching after the first
// delivery. A duplicate arrives with the keypress; the wait only has to outlast
// the line discipline, and the probe finishes as soon as one owner has acted.
const interruptProbeSettle = 200 * time.Millisecond

// TestInterruptProbe is a subprocess entry point for the routing tests below.
// It owns the pty as its controlling terminal and reports readiness, every
// signal and every byte, then a final count, so a test can tell a single
// delivery from a duplicate, a byte from a signal, and a normal run from a
// killed one.
func TestInterruptProbe(t *testing.T) {
	if os.Getenv("RSBX_TEST_INTERRUPT_PROBE") == "" {
		return
	}
	report := bufio.NewWriter(os.NewFile(3, "probe-report"))
	var reportMu sync.Mutex
	var signals, bytes atomic.Int32
	// The signal handler, the reader and the main goroutine all report through
	// one bufio.Writer. Unsynchronized flushes drop lines and trip the race
	// detector in the probe, which the driver can only see as a report that
	// closed before DONE.
	writeLine := func(format string, args ...any) {
		fmt.Fprintf(report, format+"\n", args...)
		report.Flush()
	}
	reportLine := func(format string, args ...any) {
		reportMu.Lock()
		defer reportMu.Unlock()
		writeLine(format, args...)
	}
	// Count and line stay under one lock so the DONE snapshot matches the
	// events the driver has already read.
	reportEvent := func(counter *atomic.Int32, format string, args ...any) {
		reportMu.Lock()
		defer reportMu.Unlock()
		counter.Add(1)
		writeLine(format, args...)
	}
	sigc := make(chan os.Signal, 8)
	signal.Notify(sigc, syscall.SIGINT)
	go func() {
		for range sigc {
			reportEvent(&signals, "SIGINT")
		}
	}()
	// The driver switches the terminal's mode before it tells this probe to
	// read, so the reader below starts on the mode the key is judged by: a
	// read that starts before the switch stays in the old line discipline and
	// a single key without a line end never wakes it.
	startReading := func() {
		go func() {
			buf := make([]byte, 1)
			for {
				n, err := os.Stdin.Read(buf)
				if n > 0 {
					reportEvent(&bytes, "BYTE %02x", buf[0])
				}
				if err != nil {
					return
				}
			}
		}()
	}
	reportLine("READY")
	control := os.NewFile(4, "control")
	var controlByte [1]byte
	if _, err := control.Read(controlByte[:]); err != nil {
		reportLine("FAIL control %v", err)
		os.Exit(1)
	}
	startReading()
	reportLine("READING")
	// Finish after the first owner has acted and the duplicate window has
	// passed. The wait for that owner is unbounded on purpose: the driver
	// bounds it with its own deadline and kills the probe on failure, while a
	// probe-side deadline turns a loaded machine into a closed report instead
	// of a missing delivery.
	for signals.Load()+bytes.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(interruptProbeSettle)
	reportMu.Lock()
	writeLine("DONE signals=%d bytes=%d", signals.Load(), bytes.Load())
	reportMu.Unlock()
	os.Exit(0)
}

// probeReport streams the probe's report lines and records how the probe
// ended, so a failure can tell a lost report from a probe that died.
type probeReport struct {
	lines   chan string
	stdout  bytes.Buffer
	stderr  bytes.Buffer
	exited  chan struct{}
	exitErr error
}

func probeExitStatus(err error) string {
	if err == nil {
		return "exit status 0"
	}
	return err.Error()
}

// awaitExit waits for the probe to exit and returns its exit error and any
// output it captured. The buffers are only read after Wait returns so the
// copy goroutines have finished writing them.
func (p *probeReport) awaitExit(t *testing.T, timeout time.Duration) (error, string) {
	t.Helper()
	select {
	case <-p.exited:
	case <-time.After(timeout):
		t.Fatalf("probe did not exit within %s", timeout)
	}
	out := strings.TrimSpace(p.stdout.String() + "\n" + p.stderr.String())
	return p.exitErr, out
}

// next returns the next report line, failing the test if the probe goes quiet.
func (p *probeReport) next(t *testing.T, deadline time.Duration) string {
	t.Helper()
	select {
	case line, ok := <-p.lines:
		if !ok {
			exitErr, output := p.awaitExit(t, 5*time.Second)
			t.Fatalf("probe report closed before the run finished: %s, output %q", probeExitStatus(exitErr), output)
		}
		return line
	case <-time.After(deadline):
		t.Fatalf("probe reported nothing for %s", deadline)
		return ""
	}
}

// startInterruptProbe starts the probe as the owning foreground group of a new
// pseudo terminal and returns the master, the pipe that tells it to start
// reading, and its report stream.
func startInterruptProbe(t *testing.T) (*os.File, *os.File, *probeReport, func()) {
	t.Helper()
	master, slave, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	reportR, reportW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	controlR, controlW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	lines := &probeReport{
		lines:  make(chan string, 32),
		exited: make(chan struct{}),
	}
	cmd := exec.Command(executable, "-test.run=^TestInterruptProbe$")
	cmd.Env = append(os.Environ(), "RSBX_TEST_INTERRUPT_PROBE=1")
	cmd.Stdin = slave
	// The driver never reads the pty master, so probe output sent there was
	// lost exactly when a dying probe needed to explain itself.
	cmd.Stdout = &lines.stdout
	cmd.Stderr = &lines.stderr
	cmd.ExtraFiles = []*os.File{reportW, controlR}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reportW.Close()
	controlR.Close()
	go func() {
		lines.exitErr = cmd.Wait()
		close(lines.exited)
	}()
	go func() {
		scanner := bufio.NewScanner(reportR)
		for scanner.Scan() {
			lines.lines <- scanner.Text()
		}
		close(lines.lines)
	}()
	done := func() {
		cmd.Process.Kill()
		<-lines.exited
		master.Close()
		slave.Close()
		reportR.Close()
		controlW.Close()
	}
	return master, controlW, lines, done
}

func entryMode() *unix.Termios {
	mode := &unix.Termios{
		Iflag: unix.ICRNL,
		Oflag: unix.OPOST | unix.ONLCR,
		Cflag: unix.CS8 | unix.CREAD,
		Lflag: unix.ISIG | unix.ICANON | unix.ECHO,
	}
	mode.Cc[unix.VINTR] = 0x03
	// A real terminal reads a byte at a time; without VMIN a raw read returns
	// immediately, which the probe sees as EOF instead of waiting for a key.
	mode.Cc[unix.VMIN] = 1
	mode.Cc[unix.VTIME] = 0
	return mode
}

// One keypress must reach exactly one owner, and only one: with ISIG in force
// the local line discipline turns the interrupt character into a single signal
// for the foreground group and the reader never sees the byte; with the proxy's
// passthrough, or a remote command that turned ISIG off, the byte survives for
// the reader and no signal is raised on either side. The probe counts every
// delivery, so a duplicate signal or a byte delivered alongside it fails here
// rather than passing on the first report.
func TestInterruptKeyRouting__SignalOrByteFollowsIsig(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a real pseudo-terminal is not a unit test")
	}
	cases := []struct {
		name              string
		mode              func() *unix.Termios
		wantSignals       int
		wantByteDelivered bool
	}{
		{"local-entry-foreground__signals-foreground-group", entryMode, 1, false},
		{"local-passthrough__keeps-byte-for-the-proxy", func() *unix.Termios { return Passthrough(entryMode()) }, 0, true},
		{"remote-isig-off__keeps-byte-for-the-command", func() *unix.Termios {
			mode := entryMode()
			mode.Lflag &^= unix.ISIG | unix.ICANON
			return mode
		}, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			master, control, reports, done := startInterruptProbe(t)
			defer done()
			if line := reports.next(t, 10*time.Second); line != "READY" {
				t.Fatalf("probe did not become ready, got %q", line)
			}
			if err := Apply(master, tc.mode()); err != nil {
				t.Fatal(err)
			}
			// The probe reads only after the mode above is in force, so a
			// single key cannot be left behind by a read that started under
			// the previous line discipline.
			if _, err := control.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			if line := reports.next(t, 10*time.Second); line != "READING" {
				t.Fatalf("probe did not start reading, got %q", line)
			}
			if _, err := master.Write([]byte{0x03}); err != nil {
				t.Fatal(err)
			}
			var signals, bytes int
			deadline := time.Now().Add(10 * time.Second)
			for time.Now().Before(deadline) {
				line := reports.next(t, 10*time.Second)
				if strings.HasPrefix(line, "DONE ") {
					var doneSignals, doneBytes int
					if _, err := fmt.Sscanf(line, "DONE signals=%d bytes=%d", &doneSignals, &doneBytes); err != nil {
						t.Fatalf("unreadable probe summary %q: %v", line, err)
					}
					if doneSignals != signals || doneBytes != bytes {
						t.Fatalf("probe summary %q disagrees with its events: %d signals, %d bytes", line, signals, bytes)
					}
					break
				}
				switch {
				case line == "SIGINT":
					signals++
				case strings.HasPrefix(line, "BYTE "):
					bytes++
				}
			}
			if exitErr, output := reports.awaitExit(t, 10*time.Second); exitErr != nil || output != "" {
				t.Fatalf("probe exited after DONE with %s, output %q", probeExitStatus(exitErr), output)
			}
			if signals != tc.wantSignals {
				t.Fatalf("signals = %d, want %d: one keypress had %d owners", signals, tc.wantSignals, signals)
			}
			if tc.wantByteDelivered && bytes != 1 {
				t.Fatalf("bytes = %d, want 1: the interrupt byte was not delivered exactly once", bytes)
			}
			if !tc.wantByteDelivered && bytes != 0 {
				t.Fatalf("bytes = %d, want 0: the interrupt byte was delivered and signalled", bytes)
			}
		})
	}
}

// A passthrough derived from a mode with a different interrupt character is not
// the same terminal setting as an owner that merely uses the same flags.
func TestIsPassthrough__ComparesTheInterruptCharacter(t *testing.T) {
	base := entryMode()
	base.Cc[unix.VINTR] = 0x18
	raw := Passthrough(base)
	if !IsPassthrough(raw, base) {
		t.Fatal("the passthrough of its own base was not recognized")
	}
	other := entryMode()
	other.Cc[unix.VINTR] = 0x03
	other.Lflag &^= unix.ICANON | unix.ECHO
	other.Iflag &^= unix.ICRNL
	other.Oflag &^= unix.OPOST
	if IsPassthrough(other, base) {
		t.Fatal("a mode with the same flags but another interrupt character was taken for the passthrough")
	}
}
