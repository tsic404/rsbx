package daemon

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// errEntryPaused tells the accept loop that a pre-switch stop asked it to
// settle; the entry is still open and may be resumed.
var errEntryPaused = errors.New("entry accept paused")

// entryListener is the Unix socket entry shared across daemon generations. It
// works on a raw non-blocking descriptor so an inherited copy never toggles the
// shared open-file-description flags under the old generation's accept loop.
type entryListener struct {
	fd    int
	wakeR int
	wakeW int

	closed      atomic.Bool
	interrupted atomic.Bool
	closeOnce   sync.Once
}

func listenUnixEntry(path string) (*entryListener, error) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("listen unix %s: bind: %w", path, err)
	}
	if err := unix.Listen(fd, 128); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if err := unix.Chmod(path, 0o600); err != nil {
		unix.Close(fd)
		return nil, err
	}
	l, err := newEntryListener(fd, path)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return l, nil
}

func inheritedUnixEntry(fd int, path string) (*entryListener, error) {
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return nil, err
	}
	usa, ok := sa.(*unix.SockaddrUnix)
	if !ok {
		return nil, errors.New("inherited descriptor is not a unix socket")
	}
	if usa.Name != path {
		return nil, fmt.Errorf("inherited listener serves %q, want %q", usa.Name, path)
	}
	accepting, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
	if err != nil {
		return nil, err
	}
	if accepting == 0 {
		return nil, errors.New("inherited descriptor is not a listening socket")
	}
	// Only ever set non-blocking: clearing it on the shared description would
	// also break the previous generation's accept loop.
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	return newEntryListener(fd, path)
}

func newEntryListener(fd int, path string) (*entryListener, error) {
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		return nil, err
	}
	return &entryListener{fd: fd, wakeR: fds[0], wakeW: fds[1]}, nil
}

func (l *entryListener) interrupt() {
	l.interrupted.Store(true)
	_, _ = unix.Write(l.wakeW, []byte{1})
}

func (l *entryListener) resume() {
	l.interrupted.Store(false)
	var buf [64]byte
	for {
		n, err := unix.Read(l.wakeR, buf[:])
		if err != nil || n == 0 {
			return
		}
	}
}

func (l *entryListener) Accept() (net.Conn, error) {
	for {
		if l.closed.Load() {
			return nil, net.ErrClosed
		}
		nfd, _, err := unix.Accept4(l.fd, unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK)
		if err == nil {
			f := os.NewFile(uintptr(nfd), "rsbxd-conn")
			conn, ferr := net.FileConn(f)
			f.Close()
			if ferr != nil {
				continue
			}
			return conn, nil
		}
		if err == unix.EINTR {
			continue
		}
		if err != unix.EAGAIN && err != unix.EWOULDBLOCK {
			if l.closed.Load() {
				return nil, net.ErrClosed
			}
			return nil, err
		}
		poll := []unix.PollFd{
			{Fd: int32(l.fd), Events: unix.POLLIN},
			{Fd: int32(l.wakeR), Events: unix.POLLIN},
		}
		if _, perr := unix.Poll(poll, -1); perr != nil {
			if perr == unix.EINTR {
				continue
			}
			if l.closed.Load() {
				return nil, net.ErrClosed
			}
			return nil, perr
		}
		if l.closed.Load() {
			return nil, net.ErrClosed
		}
		if l.interrupted.Load() {
			return nil, errEntryPaused
		}
	}
}

// Close releases this generation's copy of the socket without unlinking the
// path; a successor may already be serving the same entry.
func (l *entryListener) Close() error {
	l.closeOnce.Do(func() {
		l.closed.Store(true)
		_ = unix.Close(l.fd)
		_ = unix.Close(l.wakeW)
		_ = unix.Close(l.wakeR)
	})
	return nil
}

func (l *entryListener) rawFD() int { return l.fd }
