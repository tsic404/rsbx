//go:build !linux

package fusefs

import (
	"os"

	"golang.org/x/sys/unix"
)

// mkdirExact creates the directory with the mode the caller asked for. The
// development host has no per-thread fs_struct to isolate a umask, so the
// process mask applies as before.
func mkdirExact(parent *os.File, name string, mode uint32) error {
	return unix.Mkdirat(int(parent.Fd()), name, mode)
}
