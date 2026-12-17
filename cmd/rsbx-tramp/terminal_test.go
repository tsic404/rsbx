package main

import (
	"testing"

	"golang.org/x/sys/unix"

	"rsbx/internal/pty"
)

// The supervisor carries the entry's mode in the captured request. A request
// without one (an older supervisor, or a non-TTY command) leaves the mode
// captured at initiation authoritative; a corrupt one is ignored rather than
// guessed at.
func TestDecodeSavedMode__UsesOnlyAValidEntryMode(t *testing.T) {
	if got := decodeSavedMode(nil); got != nil {
		t.Fatalf("missing entry mode = %+v, want nil", got)
	}
	if got := decodeSavedMode([]byte("short")); got != nil {
		t.Fatalf("corrupt entry mode = %+v, want nil", got)
	}
	mode := &unix.Termios{Lflag: unix.ISIG | unix.ICANON | unix.ECHO}
	mode.Cc[unix.VINTR] = 0x18
	if got := decodeSavedMode(pty.Encode(mode)); !pty.SameMode(got, mode) {
		t.Fatalf("decoded entry mode = %+v, want %+v", got, mode)
	}
}

// A proxy that does not own the input leaves the terminal to whoever does: the
// mode is only changed when the terminal reports this process as its foreground
// group, so a background job cannot install its passthrough over the entry's
// rules. The owned direction is exercised end to end by the session scenarios.
func TestSyncForeground__LeavesTheModeToItsOwner(t *testing.T) {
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
		Oflag: unix.OPOST | unix.ONLCR,
		Cflag: unix.CS8 | unix.CREAD,
		Lflag: unix.ISIG | unix.ICANON | unix.ECHO,
	}
	entry.Cc[unix.VINTR] = 0x03
	if err := pty.Apply(slave, entry); err != nil {
		t.Fatal(err)
	}
	terminal := &proxyTerminal{fd: slave, captured: entry}
	if pty.IsForeground(slave) {
		t.Skip("this test process owns the pseudo terminal it just created")
	}
	terminal.syncForeground()
	seen, err := pty.Capture(slave)
	if err != nil {
		t.Fatal(err)
	}
	if !pty.SameMode(seen, entry) {
		t.Fatalf("background proxy changed the owner's mode: %+v, want %+v", seen, entry)
	}
	if terminal.restore != nil {
		t.Fatal("background proxy recorded a mode to restore")
	}
}
