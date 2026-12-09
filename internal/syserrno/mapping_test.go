package syserrno

import (
	"errors"
	"fmt"
	"io/fs"
	"syscall"
	"testing"
)

// os.ErrPermission and os.ErrExist carry no syscall.Errno of their own; a
// caller that only checked the raw errno would map a wrapped permission error
// to EIO. Each sentinel has to answer with the errno it stands for.
func TestOfFilesystemSentinels__MapToTheirErrno(t *testing.T) {
	for _, c := range []struct {
		err  error
		want syscall.Errno
	}{
		{fmt.Errorf("open config: %w", fs.ErrPermission), syscall.EACCES},
		{fmt.Errorf("create task: %w", fs.ErrExist), syscall.EEXIST},
		{&fs.PathError{Op: "mkdir", Path: "/x", Err: fs.ErrExist}, syscall.EEXIST},
	} {
		if got := Of(c.err); got != c.want {
			t.Errorf("Of(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

// Every phrase the text fallback knows has to map to its errno, because a
// transport that carries only text has nothing else to go on.
func TestOfTextKnownPhrases__MapToErrno(t *testing.T) {
	for _, c := range []struct {
		msg  string
		want syscall.Errno
	}{
		{"open /x: no such file or directory", syscall.ENOENT},
		{"open /x: permission denied", syscall.EACCES},
		{"mount: operation not permitted", syscall.EPERM},
		{"read /x: is a directory", syscall.EISDIR},
		{"open /x/y: not a directory", syscall.ENOTDIR},
		{"rmdir /x: directory not empty", syscall.ENOTEMPTY},
		{"create /x: file exists", syscall.EEXIST},
		{"ioctl: invalid argument", syscall.EINVAL},
		{"write: no space left on device", syscall.ENOSPC},
		{"open: read-only file system", syscall.EROFS},
		{"open: file name too long", syscall.ENAMETOOLONG},
		{"unmount: device or resource busy", syscall.EBUSY},
		{"rename: cross-device link", syscall.EXDEV},
		{"something else entirely", syscall.EIO},
	} {
		if got := OfText(c.msg); got != c.want {
			t.Errorf("OfText(%q) = %v, want %v", c.msg, got, c.want)
		}
	}
	if got := Of(errors.New("write: device or resource busy")); got != syscall.EBUSY {
		t.Errorf("Of(text-only) = %v, want EBUSY", got)
	}
}
