//go:build linux

package sandbox

import (
	"golang.org/x/sys/unix"
)

// A process may borrow a terminal as stdio without owning its controlling
// session. Only the actual owner changes foreground pgids. The controller
// records/restores host-namespace ids; PID 1 supplies its entry's private-id
// pgid to the ioctl, which the kernel translates in the calling namespace.
func terminalOwnership(fd int) (int, bool, error) {
	if !isTerminal(fd) {
		return 0, false, nil
	}
	ttySession, err := unix.IoctlGetInt(fd, unix.TIOCGSID)
	if err != nil {
		return 0, false, nil
	}
	session, err := unix.Getsid(0)
	if err != nil {
		return 0, false, err
	}
	if ttySession != session {
		return 0, false, nil
	}
	group, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	if err != nil {
		return 0, false, err
	}
	return group, true, nil
}

// ownedForeground returns the descriptor whose input this process group owns.
// Ownership is a live question, not a session-long one: the launcher hands the
// terminal to the entry's group once the sandbox starts, and from then on the
// queue belongs to the entry.
func ownedForeground() (int, bool) {
	for fd := 0; fd < 3; fd++ {
		group, owned, err := terminalOwnership(fd)
		if err != nil || !owned || group != unix.Getpgrp() {
			continue
		}
		return fd, true
	}
	return -1, false
}

// DiscardPendingInput drops bytes queued on the caller's terminal but not yet
// read. A session cancelled while its caller still owned input must not hand
// that input to its own entry or to a session started later; once the entry has
// the foreground the queue is the entry's and is not the caller's to clear.
func DiscardPendingInput() {
	fd, ok := ownedForeground()
	if !ok {
		return
	}
	_ = unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH)
}

// DiscardStartInput drops the input a cancelled start still owned. Once the
// entry has held the terminal the queue is the entry's: this controller is no
// longer its owner, and the session's own proxy discards what it held.
func (p *Plan) DiscardStartInput() {
	if p.entryHeldTerminal.Load() {
		return
	}
	DiscardPendingInput()
}
