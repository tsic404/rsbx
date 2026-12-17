package pty

import (
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// TerminalModeSize is the encoded Linux termios layout: four flag words, the
// line discipline, the NCCS control characters, then both speeds. Callers use
// it to bound and validate the wire field before decoding.
// nccs is Linux's NCCS, the width of the control character table in
// struct termios. The wire layout below is fixed by that kernel ABI.
const nccs = 32

const TerminalModeSize = 4*4 + 1 + nccs + 4 + 4

// Capture returns the terminal mode currently in effect on f. For a pseudo
// terminal either side names the same mode, so the caller may capture from the
// master or the slave.
func Capture(f *os.File) (*unix.Termios, error) {
	t, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	if err != nil {
		return nil, fmt.Errorf("read terminal mode: %w", err)
	}
	return t, nil
}

// Apply installs t on the terminal. t is either captured here or decoded from
// the request that brought the mode over the wire. The caller may not be the
// foreground group — a handover restores the mode while it still owns the
// front, other callers may already be past it — so the job-control signal of
// the ioctl is blocked for the call and the kernel's own foreground-group
// check answers as an error instead.
func Apply(f *os.File, t *unix.Termios) error {
	if t == nil {
		return nil
	}
	return blockJobControl(func() error {
		if err := unix.IoctlSetTermios(int(f.Fd()), unix.TCSETS, t); err != nil {
			return fmt.Errorf("set terminal mode: %w", err)
		}
		return nil
	})
}

// DiscardInput drops the bytes queued on the terminal but not yet read,
// including a partially typed line. It is a handover's final discard: the
// entry's mode is already in force, so bytes arriving after this ioctl belong
// to the entry and no later step may clear input again. The caller may already
// be the background group, so the job-control signal of the flush is blocked
// for the call and the ioctl's own check answers as an error.
func DiscardInput(f *os.File) error {
	return blockJobControl(func() error {
		if err := unix.IoctlSetInt(int(f.Fd()), unix.TCFLSH, unix.TCIFLUSH); err != nil {
			return fmt.Errorf("discard terminal input: %w", err)
		}
		return nil
	})
}

// ApplyChecked installs t on the terminal with the kernel's own
// foreground-group check in force. A handover that lost the front between its
// ownership read and this ioctl must fail here and change nothing, instead of
// being let through because the job-control signal of the ioctl is blocked;
// the caller keeps a SIGTTOU handler active so a refused ioctl does not stop
// the process group.
func ApplyChecked(f *os.File, t *unix.Termios) error {
	if t == nil {
		return nil
	}
	return runTerminalCheck(func() error {
		if err := unix.IoctlSetTermios(int(f.Fd()), unix.TCSETS, t); err != nil {
			return fmt.Errorf("set terminal mode: %w", err)
		}
		return nil
	})
}

// DiscardInputChecked is DiscardInput with the kernel's own foreground-group
// check in force, so the final discard of a handover that lost the front is
// refused instead of clearing another owner's queue.
func DiscardInputChecked(f *os.File) error {
	return runTerminalCheck(func() error {
		if err := unix.IoctlSetInt(int(f.Fd()), unix.TCFLSH, unix.TCIFLUSH); err != nil {
			return fmt.Errorf("discard terminal input: %w", err)
		}
		return nil
	})
}

// Passthrough returns the byte-passthrough mode a proxy needs while it owns
// the local foreground: no signal generation, no local echo and no input
// buffering or rewriting. Output processing is off as well, so the remote line
// discipline's already-edited bytes reach the terminal unchanged. The control
// character table survives, so applying the captured mode restores the
// initiator's interrupt character.
func Passthrough(t *unix.Termios) *unix.Termios {
	raw := *t
	raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP |
		unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	raw.Oflag &^= unix.OPOST
	raw.Lflag &^= unix.ECHO | unix.ECHOE | unix.ECHOK | unix.ECHONL |
		unix.ICANON | unix.ISIG | unix.IEXTEN
	raw.Cflag &^= unix.CSIZE | unix.PARENB
	raw.Cflag |= unix.CS8
	raw.Cc[unix.VMIN] = 1
	raw.Cc[unix.VTIME] = 0
	return &raw
}

// SameMode reports whether a and b describe the same terminal settings.
func SameMode(a, b *unix.Termios) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Iflag != b.Iflag || a.Oflag != b.Oflag || a.Cflag != b.Cflag ||
		a.Lflag != b.Lflag || a.Line != b.Line ||
		a.Ispeed != b.Ispeed || a.Ospeed != b.Ospeed {
		return false
	}
	return a.Cc == b.Cc
}

// InitialMode returns the local mode a new remote job inherits: the
// initiator's mode from before any proxy switched the terminal to byte
// passthrough. When the terminal is already in a proxy's passthrough mode,
// the saved pre-passthrough mode is the initiator's setting.
func InitialMode(current, saved *unix.Termios) *unix.Termios {
	if current == nil {
		return saved
	}
	if IsPassthrough(current, saved) {
		return saved
	}
	return current
}

// IsPassthrough reports whether current is the passthrough Passthrough derives
// from base. Flags alone cannot answer that: an owner that happens to use the
// same flags with a different interrupt character is not a proxy passthrough,
// and treating it as one would hand the next job the wrong VINTR. The control
// character table therefore takes part. Of Cflag only the bits Passthrough
// changes are compared, because the driver normalizes others, such as CREAD,
// when a mode is installed.
func IsPassthrough(current, base *unix.Termios) bool {
	if current == nil || base == nil {
		return false
	}
	raw := Passthrough(base)
	const sizeAndParity = unix.CSIZE | unix.PARENB
	return current.Iflag == raw.Iflag &&
		current.Oflag == raw.Oflag &&
		current.Lflag == raw.Lflag &&
		current.Cflag&sizeAndParity == raw.Cflag&sizeAndParity &&
		current.Cc == raw.Cc
}

// IsForeground reports whether this process's group owns input on f.
func IsForeground(f *os.File) bool {
	fg, err := unix.IoctlGetInt(int(f.Fd()), unix.TIOCGPGRP)
	return err == nil && fg == unix.Getpgrp()
}

// SetForegroundGroup makes group the terminal's foreground process group. A
// background caller would be stopped by SIGTTOU, so that signal is blocked for
// the call only and the exact mask is restored afterwards; the handler and
// disposition of the calling program stay untouched.
func SetForegroundGroup(fd, group int) error {
	return blockJobControl(func() error {
		if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPGRP, group); err != nil {
			return fmt.Errorf("hand over terminal foreground: %w", err)
		}
		return nil
	})
}

// SetForegroundGroupChecked makes group the terminal's foreground process
// group with the kernel's own foreground-group check in force, so a handover
// that lost the front before the move is refused instead of moving it for a
// group that no longer owns the terminal.
func SetForegroundGroupChecked(fd, group int) error {
	return runTerminalCheck(func() error {
		if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPGRP, group); err != nil {
			return fmt.Errorf("hand over terminal foreground: %w", err)
		}
		return nil
	})
}

// runTerminalCheck runs fn with SIGTTOU unblocked in the calling thread, so
// the kernel's own foreground-group check answers the ioctl instead of being
// skipped for a blocked signal. The caller keeps a SIGTTOU handler active for
// the window, because a refused ioctl sends that signal to the process group.
// The thread is pinned so the mask belongs to the thread performing the ioctl.
func runTerminalCheck(fn func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var set, old unix.Sigset_t
	set.Val[0] = 1 << (uint(unix.SIGTTOU) - 1)
	if err := unix.PthreadSigmask(unix.SIG_UNBLOCK, &set, &old); err != nil {
		return fmt.Errorf("unblock terminal job-control signal: %w", err)
	}
	ioctlErr := fn()
	if restoreErr := unix.PthreadSigmask(unix.SIG_SETMASK, &old, nil); restoreErr != nil && ioctlErr == nil {
		return fmt.Errorf("restore terminal signal mask: %w", restoreErr)
	}
	return ioctlErr
}

// blockJobControl runs fn with SIGTTOU blocked, restoring the exact mask
// afterwards. Terminals change hands while the caller may already be the
// background group, and the job-control signal of such an ioctl would stop it
// before it restores the terminal it is handing back.
func blockJobControl(fn func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	mask := uint64(1) << uint(unix.SIGTTOU-1)
	var old uint64
	_, _, errno := unix.RawSyscall6(unix.SYS_RT_SIGPROCMASK, unix.SIG_BLOCK,
		uintptr(unsafe.Pointer(&mask)), uintptr(unsafe.Pointer(&old)), 8, 0, 0)
	if errno != 0 {
		return fmt.Errorf("block terminal job-control signal: %w", errno)
	}
	ioctlErr := fn()
	_, _, restoreErr := unix.RawSyscall6(unix.SYS_RT_SIGPROCMASK, unix.SIG_SETMASK,
		uintptr(unsafe.Pointer(&old)), 0, 8, 0, 0)
	if ioctlErr != nil {
		return ioctlErr
	}
	if restoreErr != 0 {
		return fmt.Errorf("restore terminal signal mask: %w", restoreErr)
	}
	return nil
}

// Encode serializes a terminal mode for the exec request. The layout is the
// Linux termios field set, independent of struct padding.
func Encode(t *unix.Termios) []byte {
	if t == nil {
		return nil
	}
	b := make([]byte, TerminalModeSize)
	binary.BigEndian.PutUint32(b[0:], t.Iflag)
	binary.BigEndian.PutUint32(b[4:], t.Oflag)
	binary.BigEndian.PutUint32(b[8:], t.Cflag)
	binary.BigEndian.PutUint32(b[12:], t.Lflag)
	b[16] = t.Line
	copy(b[17:17+nccs], t.Cc[:])
	binary.BigEndian.PutUint32(b[17+nccs:], t.Ispeed)
	binary.BigEndian.PutUint32(b[21+nccs:], t.Ospeed)
	return b
}

// Decode parses a mode encoded by Encode. A field of the wrong size is
// rejected instead of being interpreted as another terminal's layout.
func Decode(b []byte) (*unix.Termios, error) {
	if len(b) != TerminalModeSize {
		return nil, fmt.Errorf("terminal mode is %d bytes, want %d", len(b), TerminalModeSize)
	}
	t := &unix.Termios{
		Iflag:  binary.BigEndian.Uint32(b[0:]),
		Oflag:  binary.BigEndian.Uint32(b[4:]),
		Cflag:  binary.BigEndian.Uint32(b[8:]),
		Lflag:  binary.BigEndian.Uint32(b[12:]),
		Line:   b[16],
		Ispeed: binary.BigEndian.Uint32(b[17+nccs:]),
		Ospeed: binary.BigEndian.Uint32(b[21+nccs:]),
	}
	copy(t.Cc[:], b[17:17+nccs])
	return t, nil
}
