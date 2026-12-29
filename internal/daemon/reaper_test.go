//go:build linux

package daemon

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// A cancelled command's process group is killed, but a descendant whose parent
// dies first is reparented. Without the daemon claiming that role, the kernel
// keeps the process as someone else's zombie forever; the session-resource
// contract requires the whole tree gone. The test stages that shape: the shell
// forks a long sleep, then the group is killed.
func TestCancelledGroup__ReapsOrphanedGrandchild(t *testing.T) {
	if err := enableSubreaper(); err != nil {
		t.Skipf("this environment does not allow becoming a child subreaper: %v", err)
	}
	reaper := newChildReaper()
	stop := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		reaper.run(stop)
	}()
	t.Cleanup(func() {
		close(stop)
		<-stopped
	})

	cmd := exec.Command("/bin/sh", "-c", "sleep 300 & wait")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := reaper.start(cmd); err != nil {
		t.Fatalf("start command: %v", err)
	}
	pgid := cmd.Process.Pid

	// Kill only after the grandchild exists, so the test judges reclamation
	// rather than a race with the shell's fork.
	kid := waitForChildOf(t, pgid)
	if err := syscall.Kill(-pgid, syscall.SIGKILL); err != nil {
		t.Fatalf("kill process group: %v", err)
	}
	_ = reaper.wait(cmd)

	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat("/proc/" + strconv.Itoa(kid)); os.IsNotExist(err) {
			return
		}
		if time.Now().After(deadline) {
			state, ppid, err := processStateAndParent(kid)
			if err != nil {
				t.Fatalf("grandchild %d was not reaped and cannot be inspected: %v", kid, err)
			}
			t.Fatalf("grandchild %d still exists (state=%q ppid=%d) after its group was killed and its parent collected", kid, state, ppid)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A direct child's exit status belongs to exec.Cmd.Wait. A reap scan that
// collects a registered child first turns that status into ECHILD, so the
// scan must leave registered pids alone until Wait has collected them.
func TestReapOrphans__SkipsRegisteredChildUntilWait(t *testing.T) {
	reaper := newChildReaper()
	cmd := exec.Command("/bin/sh", "-c", "exit 7")
	if err := reaper.start(cmd); err != nil {
		t.Fatalf("start command: %v", err)
	}
	pid := cmd.Process.Pid
	deadline := time.Now().Add(5 * time.Second)
	for {
		state, ppid, err := processStateAndParent(pid)
		if err == nil && ppid == os.Getpid() && state == "Z" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("direct child %d never became a zombie (state=%q ppid=%d err=%v)", pid, state, ppid, err)
		}
		time.Sleep(5 * time.Millisecond)
	}

	reaper.reapOrphans()

	err := reaper.wait(cmd)
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 7 {
		t.Fatalf("wait after reap scan = %v, want exit status 7", err)
	}
	if directChildPids(reaper)[pid] {
		t.Fatalf("pid %d still registered after wait", pid)
	}
}

func directChildPids(reaper *childReaper) map[int]bool {
	reaper.mu.Lock()
	defer reaper.mu.Unlock()
	pids := make(map[int]bool, len(reaper.direct))
	for pid := range reaper.direct {
		pids[pid] = true
	}
	return pids
}

// waitForChildOf returns the pid of a child of parent, waiting until one
// appears.
func waitForChildOf(t *testing.T, parent int) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if pid := firstChildOf(parent); pid != 0 {
			return pid
		}
		if time.Now().After(deadline) {
			t.Fatalf("no child of %d appeared", parent)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// firstChildOf reports one child of parent, or 0.
func firstChildOf(parent int) int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if _, ppid, err := processStateAndParent(pid); err == nil && ppid == parent {
			return pid
		}
	}
	return 0
}
