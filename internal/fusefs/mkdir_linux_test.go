//go:build linux

package fusefs

import (
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

// useExactMkdirWorker installs w as the worker every local mkdir goes through
// for the rest of the test, then restores the production worker.
func useExactMkdirWorker(t *testing.T, w *exactMkdirWorker) {
	t.Helper()
	saved := exactMkdir
	exactMkdir = w
	t.Cleanup(func() {
		exactMkdir = saved
		w.stop()
	})
}

// stop releases the worker's thread after its last request. Only a test calls
// it: the production worker serves for the life of the process.
func (w *exactMkdirWorker) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.requests != nil {
		close(w.requests)
		w.requests = nil
	}
}

// dropCapFSETIDOnThread clears CAP_FSETID in the calling thread's effective
// set and reports what it leaves behind. Capabilities are per thread, so this
// only reaches the thread that calls mkdirat when the worker itself runs it;
// dropping the bit on the test's goroutine would leave the creating thread
// privileged and prove nothing.
func dropCapFSETIDOnThread(effective *atomic.Uint32) error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return err
	}
	data[0].Effective &^= 1 << unix.CAP_FSETID
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return err
	}
	var after [2]unix.CapUserData
	if err := unix.Capget(&hdr, &after[0]); err != nil {
		return err
	}
	effective.Store(after[0].Effective)
	return nil
}
