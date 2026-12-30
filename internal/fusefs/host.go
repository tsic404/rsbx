package fusefs

import (
	"errors"
	"os"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"rsbx/internal/proto"
)

// hostObject is a metadata descriptor for one inode. It is never reopened by
// an unrooted sandbox pathname. Linux IO descriptors reopen this pin through
// /proc/self/fd, so replacing or removing the pathname cannot change its bytes.
type hostObject struct {
	mu     sync.Mutex
	file   *os.File
	parent *os.File // development-host fallback; Linux needs only the inode pin
	name   string
	attr   proto.Attr
	link   string
}

func duplicateFile(f *os.File) (*os.File, error) {
	if f == nil {
		return nil, syscall.EBADF
	}
	fd, err := unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), f.Name()), nil
}

func (h *hostObject) stat() (proto.Attr, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.file == nil {
		if h.parent != nil && kind(h.attr.Mode) == proto.SIFLNK {
			return h.attr, nil
		}
		return proto.Attr{}, syscall.EBADF
	}
	fi, err := h.file.Stat()
	if err != nil {
		return proto.Attr{}, err
	}
	a := hostAttr(fi)
	if kind(a.Mode) == proto.SIFLNK {
		a.Size = uint64(len(h.link))
	}
	return a, nil
}

func (h *hostObject) open(flags uint32) (*os.File, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if kind(h.attr.Mode) == proto.SIFLNK {
		return nil, syscall.ELOOP
	}
	if h.file == nil {
		return nil, syscall.EBADF
	}
	return reopenHost(h, flags)
}

// statfs reads capacity through the pinned descriptor, so the answer belongs
// to the filesystem hosting the inode this object names rather than to
// whatever the name resolves to at query time.
func (h *hostObject) statfs() (proto.Statfs, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.file == nil {
		return proto.Statfs{}, syscall.EBADF
	}
	return statfsFile(h.file)
}

func (h *hostObject) close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	var result error
	if h.file != nil {
		result = h.file.Close()
		h.file = nil
	}
	if h.parent != nil {
		result = errors.Join(result, h.parent.Close())
		h.parent = nil
	}
	return result
}

// fileModeFromUnix converts a kernel mode word to the FileMode that os.Chmod
// expects. The two encodings differ: a mode word keeps setuid (0o4000), setgid
// (0o2000) and sticky (0o1000) inside the number, while os.FileMode keeps them
// as flags above the permission bits. Handing a word straight to os.FileMode
// drops every special bit, and handing a FileMode to a kernel mode_t turns its
// flags into unrelated permission bits.
func fileModeFromUnix(word uint32) os.FileMode {
	m := os.FileMode(word & 0o777)
	if word&unix.S_ISUID != 0 {
		m |= os.ModeSetuid
	}
	if word&unix.S_ISGID != 0 {
		m |= os.ModeSetgid
	}
	if word&unix.S_ISVTX != 0 {
		m |= os.ModeSticky
	}
	return m
}

func hostAttr(fi os.FileInfo) proto.Attr {
	a := proto.Attr{Mode: proto.SIFREG | uint32(fi.Mode().Perm()), Size: uint64(fi.Size()), Mtime: fi.ModTime().Unix(), MtimeNsec: uint32(fi.ModTime().Nanosecond())}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		a.Mode = uint32(st.Mode)
		a.Ino, a.Dev = uint64(st.Ino), uint64(st.Dev)
		a.UID, a.GID, a.Nlink = st.Uid, st.Gid, uint32(st.Nlink)
		fillHostTimes(&a, st)
	}
	return a
}
