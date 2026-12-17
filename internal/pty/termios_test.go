package pty

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func entryTerminalMode() *unix.Termios {
	mode := &unix.Termios{
		Iflag: unix.ICRNL | unix.IXON,
		Oflag: unix.OPOST | unix.ONLCR,
		Cflag: unix.CS8 | unix.CREAD,
		Lflag: unix.ISIG | unix.ICANON | unix.ECHO | unix.ECHOE | unix.ECHOK | unix.ECHONL,
	}
	mode.Cc[unix.VINTR] = 0x18
	mode.Cc[unix.VERASE] = 0x7f
	return mode
}

// While a proxy owns the local foreground the local line discipline must not
// generate signals or buffer a line: the interrupt character has to reach the
// remote pty as a byte so the remote foreground group receives the only
// SIGINT. The control character table stays, so applying the captured mode
// restores the initiator's interrupt character.
func TestPassthroughMode__DisablesLocalSignalsEchoAndBuffering(t *testing.T) {
	entry := entryTerminalMode()
	raw := Passthrough(entry)
	if raw.Lflag&(unix.ISIG|unix.ICANON|unix.ECHO|unix.ECHOE|unix.ECHOK|unix.ECHONL) != 0 {
		t.Fatalf("passthrough keeps line discipline flags: lflag=%#x", raw.Lflag)
	}
	if raw.Iflag&(unix.ICRNL|unix.IXON) != 0 {
		t.Fatalf("passthrough keeps input rewriting: iflag=%#x", raw.Iflag)
	}
	if raw.Oflag&unix.OPOST != 0 {
		t.Fatalf("passthrough keeps output processing: oflag=%#x", raw.Oflag)
	}
	if raw.Cc[unix.VINTR] != 0x18 || raw.Cc[unix.VERASE] != 0x7f {
		t.Fatalf("passthrough lost the control characters needed to restore: %#v", raw.Cc)
	}
	if raw.Cc[unix.VMIN] != 1 || raw.Cc[unix.VTIME] != 0 {
		t.Fatalf("passthrough read timer = vmin %d vtime %d, want 1/0", raw.Cc[unix.VMIN], raw.Cc[unix.VTIME])
	}
	if entry.Lflag == raw.Lflag || entry.Iflag == raw.Iflag {
		t.Fatal("passthrough mutated the mode it was given")
	}
}

// A new remote job inherits the initiator's mode from before any proxy
// switched the terminal to passthrough; a job begun from inside an existing
// passthrough inherits the saved pre-passthrough mode instead of the raw one.
func TestInitialMode__UsesInitiatorModeFromBeforePassthrough(t *testing.T) {
	entry := entryTerminalMode()
	if got := InitialMode(entry, nil); !SameMode(got, entry) {
		t.Fatalf("initial mode without a saved mode = %+v, want the entry mode", got)
	}
	saved := entryTerminalMode()
	if got := InitialMode(Passthrough(saved), saved); !SameMode(got, saved) {
		t.Fatalf("initial mode inside a passthrough = %+v, want the saved mode", got)
	}
	if got := InitialMode(entry, saved); !SameMode(got, entry) {
		t.Fatalf("initial mode with an unrelated saved mode = %+v, want the current mode", got)
	}
	// The driver may normalize Cflag when the passthrough is installed; that
	// must not make the active passthrough look like the entry's own mode.
	installed := Passthrough(saved)
	installed.Cflag |= unix.CREAD
	if got := InitialMode(installed, saved); !SameMode(got, saved) {
		t.Fatalf("normalized passthrough = %+v, want the saved mode", got)
	}
}

func TestTerminalModeWire__RoundTripsEveryField(t *testing.T) {
	in := entryTerminalMode()
	in.Line = 3
	in.Ispeed = 38400
	in.Ospeed = 9600
	out, err := Decode(Encode(in))
	if err != nil {
		t.Fatal(err)
	}
	if !SameMode(in, out) {
		t.Fatalf("round trip = %+v, want %+v", out, in)
	}
}

func TestTerminalModeWire__RejectsWrongSize(t *testing.T) {
	for _, body := range [][]byte{nil, make([]byte, TerminalModeSize-1), make([]byte, TerminalModeSize+1)} {
		if _, err := Decode(body); err == nil {
			t.Fatalf("%d-byte mode was accepted", len(body))
		}
	}
}

// Both sides of one pseudo terminal describe one mode, and installing a mode
// on either side is visible from the other.
func TestCaptureApplyOnPtyPair__BothSidesSeeOneMode(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a real pseudo-terminal is not a unit test")
	}
	master, slave, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()

	mode, err := Capture(slave)
	if err != nil {
		t.Fatal(err)
	}
	mode.Lflag &^= unix.ISIG
	mode.Cc[unix.VINTR] = 0x18
	if err := Apply(master, mode); err != nil {
		t.Fatal(err)
	}
	seen, err := Capture(slave)
	if err != nil {
		t.Fatal(err)
	}
	if seen.Lflag&unix.ISIG != 0 || seen.Cc[unix.VINTR] != 0x18 {
		t.Fatalf("mode applied on the master is invisible on the slave: lflag=%#x intr=%#x", seen.Lflag, seen.Cc[unix.VINTR])
	}
}

// The handover's final discard clears bytes queued while the entry's own mode
// is in force: nothing queued before it survives it, while a byte arriving
// after it is the entry's and stays readable.
func TestDiscardInputOnPtyPair__ClearsQueuedBytesInTheRestoredMode(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a real pseudo-terminal is not a unit test")
	}
	master, slave, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()

	mode, err := Capture(slave)
	if err != nil {
		t.Fatal(err)
	}
	mode.Lflag &^= unix.ICANON
	mode.Lflag |= unix.ISIG
	mode.Cc[unix.VINTR] = 0x18
	mode.Cc[unix.VMIN] = 1
	if err := Apply(master, Passthrough(mode)); err != nil {
		t.Fatal(err)
	}
	if err := Apply(master, mode); err != nil {
		t.Fatal(err)
	}
	if _, err := master.Write([]byte("echo OLD")); err != nil {
		t.Fatal(err)
	}
	poll := []unix.PollFd{{Fd: int32(slave.Fd()), Events: unix.POLLIN}}
	if n, err := unix.Poll(poll, 1000); err != nil || n == 0 {
		t.Fatalf("queued bytes never became readable: n=%d err=%v", n, err)
	}
	if err := DiscardInput(slave); err != nil {
		t.Fatal(err)
	}
	poll[0].Revents = 0
	if n, err := unix.Poll(poll, 0); err != nil || n != 0 || poll[0].Revents&unix.POLLIN != 0 {
		t.Fatalf("final discard left input readable: n=%d revents=%#x err=%v", n, poll[0].Revents, err)
	}
	seen, err := Capture(slave)
	if err != nil {
		t.Fatal(err)
	}
	if !SameMode(seen, mode) {
		t.Fatalf("final discard changed the restored mode: %+v, want %+v", seen, mode)
	}
	// Bytes arriving after the final discard are the entry's and stay queued.
	if _, err := master.Write([]byte("echo NEW")); err != nil {
		t.Fatal(err)
	}
	poll[0].Revents = 0
	if n, err := unix.Poll(poll, 1000); err != nil || n == 0 {
		t.Fatalf("bytes after the final discard did not stay readable: n=%d err=%v", n, err)
	}
	buf := make([]byte, 16)
	n, err := slave.Read(buf)
	if err != nil || string(buf[:n]) != "echo NEW" {
		t.Fatalf("read after final discard = %q, %v, want \"echo NEW\"", buf[:n], err)
	}
}

// TestTerminalOperations__RunOnAPair drives the mode, discard and foreground
// primitives on a pseudo terminal the test process has not made its
// controlling terminal: they are descriptor operations, so they work without
// owning the front, and the short-coverage run still exercises them.
func TestTerminalOperations__RunOnAPair(t *testing.T) {
	master, slave, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	mode, err := Capture(slave)
	if err != nil {
		t.Fatal(err)
	}
	mode.Cc[unix.VMIN] = 1
	if err := Apply(slave, Passthrough(mode)); err != nil {
		t.Fatal(err)
	}
	seen, err := Capture(slave)
	if err != nil {
		t.Fatal(err)
	}
	if !SameMode(seen, Passthrough(mode)) {
		t.Fatalf("applied mode = %+v, want the passthrough of %+v", seen, mode)
	}
	if _, err := master.Write([]byte("queued")); err != nil {
		t.Fatal(err)
	}
	if err := DiscardInput(slave); err != nil {
		t.Fatal(err)
	}
	// A pty with no session owner has no foreground group to report; the call
	// must still answer through the descriptor.
	if group, err := GetForegroundGroup(slave); err == nil {
		if group < 0 {
			t.Fatalf("foreground group = %d", group)
		}
	} else if !errors.Is(err, unix.ENOTTY) {
		t.Fatalf("foreground group err = %v, want ENOTTY without an owner", err)
	}
}
