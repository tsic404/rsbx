//go:build linux

package daemon

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func StartChildReaper() error {
	if err := enableSubreaper(); err != nil {
		return err
	}
	startReaper()
	return nil
}

// enableSubreaper makes this process the reaper for descendants whose own
// parent dies first.
func enableSubreaper() error {
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("rsbxd: become child subreaper: %w", err)
	}
	return nil
}
