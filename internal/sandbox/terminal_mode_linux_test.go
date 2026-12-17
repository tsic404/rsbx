//go:build linux

package sandbox

import (
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"

	"rsbx/internal/pty"
)

// takeoverMode is the mode an entry hands over: flags that a passthrough also
// clears, plus a non-default interrupt character.
func takeoverMode() *unix.Termios {
	mode := &unix.Termios{
		Iflag: unix.ICRNL,
		Oflag: unix.OPOST | unix.ONLCR,
		Cflag: unix.CS8 | unix.CREAD,
		Lflag: unix.ISIG | unix.ICANON | unix.ECHO,
	}
	mode.Cc[unix.VINTR] = 0x18
	return mode
}

// A job started while a proxy holds the terminal in byte passthrough inherits
// the mode that proxy took over from, never the raw passthrough; a job started
// while the owner's own mode is in force inherits that mode, even when it is
// byte-for-byte the passthrough a proxy would have installed.
func TestTerminalMode__UsesTheTakeoverSnapshotNotThePassthrough(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a real pseudo-terminal is not a unit test")
	}
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	fd := int(slave.Fd())
	tr := &tracer{reverseSpec: &launchSpec{ManageTTY: true, TerminalFD: fd}}
	pid := os.Getpid()

	// The entry's own mode is what a job started now inherits, and it becomes
	// the snapshot the job's proxy will take over from.
	entry := takeoverMode()
	if err := pty.Apply(slave, entry); err != nil {
		t.Fatal(err)
	}
	if got := tr.terminalMode(pid); got == nil || !pty.SameMode(got, entry) {
		t.Fatalf("mode without a takeover = %+v, want the entry's own %+v", got, entry)
	}
	if tr.terminalBase == nil || !pty.SameMode(tr.terminalBase, entry) {
		t.Fatalf("recorded takeover snapshot = %+v, want %+v", tr.terminalBase, entry)
	}

	// The entry can set exactly the passthrough a proxy would install. With no
	// proxy in front that is its own setting, not a takeover, so a nested job
	// inherits it as it stands: the recorded snapshot must not answer for it.
	if err := pty.Apply(slave, pty.Passthrough(entry)); err != nil {
		t.Fatal(err)
	}
	got := tr.terminalMode(pid)
	if got == nil || !pty.SameMode(got, pty.Passthrough(entry)) {
		t.Fatalf("own raw mode = %+v, want the current mode, not the snapshot %+v", got, entry)
	}
	if got.Lflag&unix.ISIG != 0 {
		t.Fatalf("own raw mode was reported as the snapshot: lflag=%#x keeps ISIG", got.Lflag)
	}

	// An interrupt character that differs from the snapshot is a different
	// mode even while the rest of the flags match the passthrough.
	own := pty.Passthrough(entry)
	own.Cc[unix.VINTR] = 0x03
	if err := pty.Apply(slave, own); err != nil {
		t.Fatal(err)
	}
	if got := tr.terminalMode(pid); got == nil || !pty.SameMode(got, own) || got.Cc[unix.VINTR] != 0x03 {
		t.Fatalf("mode with the owner's own interrupt character = %+v, want %+v", got, own)
	}
}

// Only the group that installed a passthrough inherits its snapshot. The cases
// are the ones a mode comparison alone gets wrong: the owner's own raw mode
// with no proxy, an interrupt character that differs, and a live proxy that
// does hold the foreground.
func TestProxyHoldsTerminal__NeedsALiveProxyOnTheForeground(t *testing.T) {
	base := takeoverMode()
	proxy := os.Getpid()
	group := unix.Getpgrp()
	held := pty.Passthrough(base)

	if !proxyHoldsTerminal(held, base, group, proxy, group) {
		t.Fatal("a live proxy in the foreground was not recognised as the passthrough's owner")
	}
	// The owner's own raw mode, byte-for-byte the passthrough: the group in
	// front is not the proxy's, so the snapshot does not describe the terminal.
	if proxyHoldsTerminal(held, base, group+1, proxy, group) {
		t.Fatal("an owner in front with the same raw mode was taken for a proxy takeover")
	}
	// Only the interrupt character differs from the passthrough.
	other := pty.Passthrough(base)
	other.Cc[unix.VINTR] = 0x03
	if proxyHoldsTerminal(other, base, group, proxy, group) {
		t.Fatal("a mode with another interrupt character was taken for the passthrough")
	}
	// A proxy that exited leaves its id behind on the terminal.
	dead := exec.Command("/bin/true")
	if err := dead.Run(); err != nil {
		t.Fatal(err)
	}
	if proxyHoldsTerminal(held, base, group, dead.Process.Pid, group) {
		t.Fatal("a proxy that exited still owned the takeover snapshot")
	}
	if proxyHoldsTerminal(held, nil, group, proxy, group) {
		t.Fatal("a missing snapshot described the terminal")
	}
}

// A launcher that does not manage a terminal must not read a mode at all: the
// request then keeps the daemon's pty default.
func TestTerminalMode__UnmanagedTerminalHasNoMode(t *testing.T) {
	tr := &tracer{reverseSpec: &launchSpec{ManageTTY: false, TerminalFD: 0}}
	if got := tr.terminalMode(0); got != nil {
		t.Fatalf("unmanaged terminal reported mode %+v", got)
	}
	closedMaster, closedSlave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer closedMaster.Close()
	fd := int(closedSlave.Fd())
	closedSlave.Close()
	tr = &tracer{reverseSpec: &launchSpec{ManageTTY: true, TerminalFD: fd}}
	if got := tr.terminalMode(0); got != nil {
		t.Fatalf("closed terminal descriptor reported mode %+v", got)
	}
}
