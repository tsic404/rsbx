package daemon

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// childReaper collects the daemon's descendants that outlive their parent.
//
// A command runs in its own process group, so ending a session kills the whole
// tree with one signal to that group. A descendant whose parent dies first is
// reparented, though: without a subreaper it goes to init, and the daemon never
// learns it ended. Its exit status then stays pending for as long as the
// daemon lives, which the session-resource contract forbids: the tree has to be
// gone, not merely stopped.
//
// The daemon therefore becomes a child subreaper (see StartChildReaper) and
// this loop collects every child that is not one of os/exec's direct children.
// Direct children are different: their status belongs to exec.Cmd.Wait, and
// reaping it here would turn a real exit code into a wait failure. They are
// registered around Start, and the scan skips registered pids. The scan holds
// the same lock as Start, so a child cannot exit and be mistaken for an orphan
// between the fork and its registration.
type childReaper struct {
	mu     sync.Mutex
	direct map[int]struct{}
}

func newChildReaper() *childReaper {
	return &childReaper{direct: make(map[int]struct{})}
}

// defaultChildReaper serves every connection of this process.
var defaultChildReaper = newChildReaper()

var defaultReaperOnce sync.Once

// startReaper starts the process-wide reaper. It is called once the daemon has
// become a subreaper, so descendants of commands are already being reparented
// here.
func startReaper() {
	defaultReaperOnce.Do(func() {
		go defaultChildReaper.run(nil)
	})
}

// start launches cmd and records it as a direct child before a reap scan can
// see it. Registration happens under the scan's lock, so the child cannot be
// collected as an orphan before its own Wait runs.
func (r *childReaper) start(cmd *exec.Cmd) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := cmd.Start(); err != nil {
		return err
	}
	r.direct[cmd.Process.Pid] = struct{}{}
	return nil
}

// wait collects a direct child started through start and only then stops
// treating its pid as direct: exec.Cmd.Wait owns the status until it returns.
func (r *childReaper) wait(cmd *exec.Cmd) error {
	err := cmd.Wait()
	r.mu.Lock()
	if cmd.Process != nil {
		delete(r.direct, cmd.Process.Pid)
	}
	r.mu.Unlock()
	return err
}

// run reaps orphaned descendants until stop is closed. A nil stop runs for the
// life of the process.
func (r *childReaper) run(stop <-chan struct{}) {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGCHLD)
	defer signal.Stop(sig)
	// A descendant may already have been reparented before the handler was in
	// place; collect what is waiting now instead of only on the next signal.
	r.reapOrphans()
	for {
		select {
		case <-sig:
			r.reapOrphans()
		case <-stop:
			return
		}
	}
}

// reapOrphans waits for every zombie child that no exec.Cmd owns. SIGCHLD
// coalesces, so one signal is answered with a scan of all current children,
// not with a single wait. A daemon learns only about its own children, so a
// command's own process tree does not make this scan frequent.
func (r *childReaper) reapOrphans() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, pid := range zombieChildren(os.Getpid()) {
		if _, direct := r.direct[pid]; direct {
			continue
		}
		var status syscall.WaitStatus
		_, _ = syscall.Wait4(pid, &status, syscall.WNOHANG, nil)
	}
}

// zombieChildren lists the zombie children of parent by reading /proc. The
// daemon has few children, and one signal may stand for several exits, so
// enumerating is simpler and more complete than waiting for one pid.
func zombieChildren(parent int) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var pids []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		state, ppid, err := processStateAndParent(pid)
		if err != nil || ppid != parent {
			continue
		}
		if state == "Z" || state == "X" {
			pids = append(pids, pid)
		}
	}
	return pids
}

// processStateAndParent reads the state and parent pid from /proc/<pid>/stat.
// The comm field may contain spaces and parentheses, so the fixed fields are
// taken after its closing one.
func processStateAndParent(pid int) (state string, ppid int, err error) {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return "", 0, err
	}
	text := string(raw)
	end := strings.LastIndexByte(text, ')')
	if end < 0 || end+2 >= len(text) {
		return "", 0, fmt.Errorf("stat of %d has no fields after comm", pid)
	}
	fields := strings.Fields(text[end+2:])
	if len(fields) < 2 {
		return "", 0, fmt.Errorf("stat of %d is truncated", pid)
	}
	ppid, err = strconv.Atoi(fields[1])
	if err != nil {
		return "", 0, fmt.Errorf("stat of %d has a bad parent: %w", pid, err)
	}
	return fields[0], ppid, nil
}
