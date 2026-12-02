//go:build linux

package fusefs

import (
	"fmt"
	"os"
	"runtime"
	"sync"

	"golang.org/x/sys/unix"
)

// mkdirExact creates a directory with exactly mode, plus whatever the parent's
// inheritance adds. The kernel that issued the FUSE request already applied the
// caller's umask to the mode it sent (this mount does not request
// FUSE_DONT_MASK), so obeying the worker's own umask as well would create a
// directory the caller never asked for. The bits such a second mask removes
// cannot be restored afterwards: a chmod by a worker that is outside the new
// directory's group and lacks CAP_FSETID clears the inherited S_ISGID
// (chmod(2)), and the shared group then stops at that level.
//
// The umask belongs to the process's fs_struct, not to the syscall, so the only
// way to create with a single mask is a thread whose fs_struct is private. That
// thread is started once, keeps umask 0 for its whole life, and only ever runs
// mkdirat; every other thread keeps the process's mask, its cwd and its root.
//
// When that private fs_struct cannot be obtained, creation fails instead of
// degrading to the ordinary syscall: the ordinary call would apply the worker's
// mask on top of the caller's, report success, and leave a directory whose
// permissions nobody asked for. An error the caller can see is the only honest
// answer, because the removed bits cannot be put back.
func mkdirExact(parent *os.File, name string, mode uint32) error {
	return exactMkdir.call(parent, name, mode)
}

type exactMkdirRequest struct {
	parent *os.File
	name   string
	mode   uint32
	done   chan error
}

type exactMkdirWorker struct {
	// initThread runs on the worker's own thread before it serves anything.
	// Production gives it the private fs_struct; a test composes the thread
	// state the case needs, such as an unprivileged worker, or fails it to
	// reach the initialisation error.
	initThread func() error
	mu         sync.Mutex
	requests   chan exactMkdirRequest
}

var exactMkdir = newExactMkdirWorker(func() error { return unix.Unshare(unix.CLONE_FS) })

func newExactMkdirWorker(initThread func() error) *exactMkdirWorker {
	return &exactMkdirWorker{initThread: initThread}
}

func (w *exactMkdirWorker) call(parent *os.File, name string, mode uint32) error {
	requests, err := w.start()
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	requests <- exactMkdirRequest{parent: parent, name: name, mode: mode, done: done}
	return <-done
}

// start returns the request channel, starting the worker on first use and
// trying again after an initialisation failure: unshare(CLONE_FS) can fail on
// memory pressure, and one such blip must not turn every later local mkdir
// into an error for the rest of the process. A failed attempt leaves nothing
// behind to undo, so retrying it is safe.
func (w *exactMkdirWorker) start() (chan exactMkdirRequest, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.requests != nil {
		return w.requests, nil
	}
	requests := make(chan exactMkdirRequest)
	ready := make(chan error, 1)
	go w.serve(requests, ready)
	if err := <-ready; err != nil {
		return nil, fmt.Errorf("fusefs: exact mkdir needs its own fs_struct: %w", err)
	}
	w.requests = requests
	return requests, nil
}

func (w *exactMkdirWorker) serve(requests <-chan exactMkdirRequest, ready chan<- error) {
	// The goroutine owns this thread for the life of the process, so the
	// private fs_struct is never handed to unrelated work.
	runtime.LockOSThread()
	if err := w.initThread(); err != nil {
		ready <- err
		return
	}
	unix.Umask(0)
	ready <- nil
	for req := range requests {
		req.done <- unix.Mkdirat(int(req.parent.Fd()), req.name, req.mode)
	}
}
