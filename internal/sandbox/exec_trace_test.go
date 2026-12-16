//go:build linux && (amd64 || arm64)

package sandbox

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// covBRequireCommittedVectors skips when this process's own startup vectors
// are not readable, and when they were changed after exec (which would make
// them unusable as the committed state a decision is validated against).
func covBRequireCommittedVectors(t *testing.T) {
	t.Helper()
	argv, env, err := committedVectors(os.Getpid())
	if err != nil {
		t.Skipf("the running process exposes no readable vectors: %v", err)
	}
	if !slices.Equal(argv, os.Args) || !slices.Equal(env, os.Environ()) {
		t.Skip("the running process no longer exposes its startup vectors")
	}
}

// covBExited builds a wait status for a normal exit with the given code.
func covBExited(code int) unix.WaitStatus {
	return unix.WaitStatus(code) << 8
}

// covBStopped builds a ptrace stop report with the given stop signal and
// PTRACE_EVENT_* cause (zero for a plain stop).
func covBStopped(sig unix.Signal, cause int) unix.WaitStatus {
	return unix.WaitStatus(0x7f) | unix.WaitStatus(sig)<<8 | unix.WaitStatus(cause)<<16
}

func TestLocalTarget__RequiresThePinnedInode(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "tool")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	policy := &execPolicy{local: map[executableID]bool{assetID(assetFor(t, tool, "local")): true}}
	if !policy.localTarget(tool) {
		t.Fatalf("pinned local program %s was not recognized", tool)
	}
	if policy.localTarget(filepath.Join(dir, "missing")) {
		t.Error("a missing path was reported as a pinned local program")
	}
	if policy.localTarget(dir) {
		t.Error("a directory was reported as a pinned local program")
	}
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if policy.localTarget(other) {
		t.Error("an unpinned program was reported as local")
	}
	// Replacing the file preserves the name but not the grant: identity is
	// the inode, never the path. Create the replacement while the pinned
	// inode is still allocated and rename it over the name, so the inode
	// cannot be reused by the filesystem.
	replacement := filepath.Join(dir, "replacement")
	if err := os.WriteFile(replacement, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, tool); err != nil {
		t.Fatal(err)
	}
	if policy.localTarget(tool) {
		t.Error("a replaced file kept the local grant of the inode it replaced")
	}
}

func TestFdTarget__IdentifiesOpenDescriptorsAndReportsBadOnes(t *testing.T) {
	if _, _, _, err := fdTarget(1<<30, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("bogus pid descriptor = %v, want EBADF", err)
	}
	if _, _, _, err := fdTarget(os.Getpid(), 1<<20); !errors.Is(err, unix.EBADF) {
		t.Fatalf("unused descriptor = %v, want EBADF", err)
	}
	f, err := os.CreateTemp(t.TempDir(), "fd-target-")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	path, id, mode, err := fdTarget(os.Getpid(), int(f.Fd()))
	if err != nil {
		t.Fatalf("inspect an open descriptor: %v", err)
	}
	if filepath.Clean(path) != filepath.Clean(f.Name()) {
		t.Errorf("descriptor path = %s, want %s", path, f.Name())
	}
	if mode&unix.S_IFMT != unix.S_IFREG {
		t.Errorf("descriptor mode %#o is not a regular file", mode&unix.S_IFMT)
	}
	if want := assetID(assetFor(t, f.Name(), "local")); id != want {
		t.Errorf("descriptor identity = %v, want %v", id, want)
	}
}

func TestNamedDaemonTarget__RequiresAStableAbsolutePathname(t *testing.T) {
	for _, tc := range []struct {
		path string
		bad  bool
	}{
		{"/usr/bin/tool", false},
		{"/tmp/plain", false},
		{"bin/tool", true},
		{"", true},
		{"/tmp/tool (deleted)", true},
		{"/tmp/tool (unreachable)", true},
	} {
		t.Run(tc.path, func(t *testing.T) {
			err := namedDaemonTarget(tc.path)
			if tc.bad && err == nil {
				t.Fatalf("unstable daemon target %q was accepted", tc.path)
			}
			if !tc.bad && err != nil {
				t.Fatalf("stable daemon target %q was refused: %v", tc.path, err)
			}
		})
	}
}

func TestSyscallError__MapsOnlyTheKernelErrorRange(t *testing.T) {
	for _, tc := range []struct {
		result int64
		want   error
	}{
		{0, nil},
		{7, nil},
		{-4096, nil},
		{-1, unix.EPERM},
		{-13, unix.EACCES},
		{-4095, unix.Errno(4095)},
	} {
		err := syscallError(tc.result)
		if tc.want == nil {
			if err != nil {
				t.Errorf("syscallError(%d) = %v, want nil", tc.result, err)
			}
			continue
		}
		if !errors.Is(err, tc.want) {
			t.Errorf("syscallError(%d) = %v, want %v", tc.result, err, tc.want)
		}
	}
}

func TestInjectedDeliverable__RefusesProcessStoppingSignals(t *testing.T) {
	for _, tc := range []struct {
		sig  unix.Signal
		want bool
	}{
		{unix.SIGKILL, false},
		{unix.SIGSTOP, false},
		{unix.SIGTSTP, false},
		{unix.SIGTTIN, false},
		{unix.SIGTTOU, false},
		{unix.SIGTERM, true},
		{unix.SIGUSR1, true},
		{unix.SIGCHLD, true},
	} {
		if got := injectedDeliverable(tc.sig); got != tc.want {
			t.Errorf("injectedDeliverable(%v) = %v, want %v", tc.sig, got, tc.want)
		}
	}
}

func TestCommitThreadGroup__BindsTheGroupToTheExecingThread(t *testing.T) {
	active := &traceTask{
		pid: 100, group: 100, stopped: false, queued: true,
		synthetic: true, interrupt: true, listening: true, newborn: true,
	}
	tr := &tracer{
		tasks: map[int]*traceTask{
			100: active,
			101: {pid: 101, group: 100},
			201: {pid: 201, group: 200},
		},
		queue:   []traceStop{{pid: 100}, {pid: 101}, {pid: 201}},
		permits: map[int]scriptPermit{100: {}},
	}
	if err := tr.commitThreadGroup(100, 300); err != nil {
		t.Fatalf("commit thread group: %v", err)
	}
	if tr.tasks[300] != active || active.pid != 300 || active.group != 300 {
		t.Fatalf("execing thread state = %+v at %p, want it rebound to 300", active, tr.tasks[300])
	}
	if !active.stopped || active.queued || active.synthetic || active.interrupt || active.listening || active.newborn {
		t.Errorf("execing thread flags were not reset: %+v", active)
	}
	for _, gone := range []int{100, 101} {
		if _, ok := tr.tasks[gone]; ok {
			t.Errorf("sibling thread %d survived the exec", gone)
		}
	}
	if tr.tasks[201] == nil {
		t.Error("an unrelated thread group was dropped by the exec")
	}
	if len(tr.queue) != 1 || tr.queue[0].pid != 201 {
		t.Errorf("queued reports = %+v, want only the unrelated thread", tr.queue)
	}
	if _, ok := tr.permits[100]; ok {
		t.Error("the execing group's script permit survived the exec")
	}
	if err := tr.commitThreadGroup(999, 1000); err == nil {
		t.Fatal("commit without an execing thread state succeeded")
	}
	noGroup := &tracer{tasks: map[int]*traceTask{1: {pid: 1}}}
	if err := noGroup.commitThreadGroup(1, 2); err == nil {
		t.Fatal("commit without a kernel thread group succeeded")
	}
}

func TestGroupOfAndAlive__ResolveWholeThreadGroupIdentity(t *testing.T) {
	const ghost = 1 << 30
	tr := &tracer{tasks: map[int]*traceTask{ghost: {pid: ghost, group: 4242}}}
	if got := tr.groupOf(ghost); got != 4242 {
		t.Errorf("groupOf(vanished) = %d, want the recorded group 4242", got)
	}
	if got := (&tracer{}).groupOf(ghost); got != ghost {
		t.Errorf("groupOf(unknown) = %d, want the pid itself", got)
	}
	if got := (&tracer{}).groupOf(os.Getpid()); got != os.Getpid() {
		t.Errorf("groupOf(self) = %d, want %d", got, os.Getpid())
	}
	recording := &tracer{tasks: map[int]*traceTask{os.Getpid(): {pid: os.Getpid(), group: 7}}}
	if got := recording.groupOf(os.Getpid()); got != os.Getpid() {
		t.Errorf("groupOf(live) = %d, want the live proc value", got)
	}

	numbered := &tracer{tasks: map[int]*traceTask{
		10: {pid: 10, group: 100},
		20: {pid: 20, group: 200},
	}}
	if !numbered.groupAlive(100, 99) {
		t.Error("a live thread in group 100 was reported gone")
	}
	if numbered.groupAlive(100, 10) {
		t.Error("group 100 stayed alive only through the exiting thread")
	}
	if !numbered.groupAlive(200, 10) {
		t.Error("an unrelated thread group was reported gone")
	}
	if (&tracer{}).groupAlive(5, 5) {
		t.Error("an empty task map reported a live group")
	}
	unity := &tracer{tasks: map[int]*traceTask{77: {pid: 77}}}
	if !unity.groupAlive(77, 1) {
		t.Error("a de-threaded execing thread was not recognized by its shared pid and group id")
	}
}

func TestImageMatches__RejectsUnapprovedExecutableImages(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	expected := assetFor(t, exe, "gateway")
	policy := &execPolicy{}
	if err := policy.imageMatches(os.Getpid(), expected); err != nil {
		t.Fatalf("the running image was rejected: %v", err)
	}
	wrong := expected
	wrong.Ino++
	if err := policy.imageMatches(os.Getpid(), wrong); err == nil || !strings.Contains(err.Error(), "unapproved inode") {
		t.Fatalf("a different inode was accepted: %v", err)
	}
	if err := policy.imageMatches(1<<30, expected); err == nil || !strings.Contains(err.Error(), "read committed executable identity") {
		t.Fatalf("a vanished tracee read = %v", err)
	}
}

func TestCompleteExecWithoutDecision__RefusesTheCommit(t *testing.T) {
	tr := &tracer{decisions: map[int]execDecision{}}
	if err := tr.completeExec(42, 7); err == nil || !strings.Contains(err.Error(), "without a recorded controller decision") {
		t.Fatalf("unrecorded exec commit = %v", err)
	}
	vanished := &tracer{
		policy:    &execPolicy{},
		decisions: map[int]execDecision{7: {expected: execAsset{Path: "/nonexistent", Dev: 1, Ino: 1}}},
	}
	if err := vanished.completeExec(1<<30, 7); !errors.Is(err, errTraceeExit) {
		t.Fatalf("exec commit for a vanished tracee = %v, want errTraceeExit", err)
	}
	if _, ok := vanished.decisions[7]; ok {
		t.Error("a decision for a vanished tracee survived the commit")
	}
}

func TestSessionReport__SkipsExitReportsAndSurfacesDispatchFailures(t *testing.T) {
	tr := &tracer{
		tasks:     map[int]*traceTask{100: {pid: 100, group: 100}},
		permits:   map[int]scriptPermit{},
		decisions: map[int]execDecision{},
		server:    &gatewayServer{},
	}
	if err := tr.sessionReport(traceStop{pid: 100, status: covBExited(0)}, true); err != nil {
		t.Fatalf("recorded exit report: %v", err)
	}
	if _, ok := tr.tasks[100]; !ok {
		t.Error("a recorded report mutated the task map")
	}
	if err := tr.sessionReport(traceStop{pid: 100, status: unix.WaitStatus(unix.SIGTERM)}, true); err != nil {
		t.Fatalf("recorded signal report: %v", err)
	}
	if err := tr.sessionReport(traceStop{pid: 100, status: covBExited(2)}, false); err != nil {
		t.Fatalf("unrecorded exit report: %v", err)
	}
	if _, ok := tr.tasks[100]; ok {
		t.Error("an unrecorded exit left its task registered")
	}
	// A stopped report that cannot be dispatched surfaces the dispatcher's
	// failure instead of being reported as a clean session step.
	tr.tasks[200] = &traceTask{pid: 200, group: 200}
	err := tr.sessionReport(traceStop{pid: 200, status: covBStopped(unix.SIGTRAP, unix.PTRACE_EVENT_SECCOMP)}, true)
	if err == nil {
		t.Fatal("a seccomp stop for a vanished tracee was dispatched successfully")
	}
}

func TestReceive__DrainsPendingReportsBeforeTheTerminalError(t *testing.T) {
	tr := &tracer{pending: []traceStop{{pid: 1, status: covBExited(0)}}}
	s, err := tr.receive()
	if err != nil || s.pid != 1 {
		t.Fatalf("pending report = %+v, %v", s, err)
	}
	terminal := errors.New("no children")
	tr.waitErr = terminal
	if _, err := tr.receive(); err != terminal {
		t.Fatalf("terminal wait error = %v, want %v", err, terminal)
	}

	reverse := &tracer{acceptReverse: true, reverseJobs: make(chan reverseJob, 1)}
	reverse.reverseJobs <- reverseJob{}
	s, err = reverse.receive()
	if err != nil || s.pid != -1 || reverse.pendingReverse == nil {
		t.Fatalf("reverse wake = %+v, %v, pending %v", s, err, reverse.pendingReverse)
	}
}

func TestResumeAndReleaseFrozen__IgnoreVanishedAndRefuseAlienTasks(t *testing.T) {
	const ghost = 1 << 30
	if err := (&tracer{}).resume(ghost, 0); err != nil {
		t.Fatalf("resume of an untracked pid: %v", err)
	}
	vanished := &traceTask{
		pid: ghost, stopped: true, interrupt: true, synthetic: true,
		listening: true, pendingSignals: []unix.Signal{unix.SIGTERM},
	}
	tr := &tracer{tasks: map[int]*traceTask{ghost: vanished}}
	if err := tr.resume(ghost, 0); err != nil {
		t.Fatalf("resume of a vanished task: %v", err)
	}
	if vanished.stopped || vanished.interrupt || vanished.synthetic || vanished.listening || vanished.pendingSignals != nil {
		t.Errorf("resume of a vanished task left state behind: %+v", vanished)
	}
	// A synthetic task that the tracer can no longer resume is released in
	// place: ptrace answers ESRCH, which is not a session failure.
	untraced := &traceTask{pid: ghost, stopped: true, synthetic: true}
	frozen := &tracer{tasks: map[int]*traceTask{ghost: untraced}}
	if err := frozen.releaseFrozen(999); err != nil {
		t.Fatalf("releaseFrozen on a vanished task: %v", err)
	}
	if untraced.stopped || untraced.synthetic {
		t.Errorf("releaseFrozen left a vanished task frozen: %+v", untraced)
	}
	if err := (&tracer{}).releaseFrozen(0); err != nil {
		t.Fatalf("releaseFrozen without frozen tasks: %v", err)
	}
}

func TestListenAndEnqueue__TrackStateWithoutALiveTracee(t *testing.T) {
	const ghost = 1 << 30
	task := &traceTask{pid: ghost, stopped: true, synthetic: true, listening: true}
	tr := &tracer{tasks: map[int]*traceTask{ghost: task}}
	if err := tr.listen(ghost); err != nil {
		t.Fatalf("listen on a vanished tracee: %v", err)
	}
	if !task.listening || task.stopped || task.synthetic {
		t.Errorf("listen did not put the task into listen mode: %+v", task)
	}
	if err := (&tracer{}).listen(ghost); err != nil {
		t.Fatalf("listen without a tracked task: %v", err)
	}
	queue := &tracer{tasks: map[int]*traceTask{5: {pid: 5}}}
	queue.enqueue(traceStop{pid: 5})
	queue.enqueue(traceStop{pid: 5})
	queue.enqueue(traceStop{pid: 6})
	if len(queue.queue) != 1 || !queue.tasks[5].queued {
		t.Errorf("queued reports = %+v, want one report for pid 5", queue.queue)
	}
}

func TestFrozenReport__QueuesOrdinaryStopsAndAbsorbsSyntheticOnes(t *testing.T) {
	tr := &tracer{
		tasks:         map[int]*traceTask{10: {pid: 10, group: 10}},
		permits:       map[int]scriptPermit{},
		decisions:     map[int]execDecision{},
		reverseGroups: map[int]bool{},
		server:        &gatewayServer{},
	}
	report, err := tr.frozenReport(999, traceStop{pid: 10, status: covBExited(0)})
	if err != nil || report || len(tr.queue) != 0 {
		t.Fatalf("exit of an unrelated task = %v, %v, queue %+v", report, err, tr.queue)
	}
	interrupted := &traceTask{pid: 11, group: 10, interrupt: true}
	tr.tasks[11] = interrupted
	report, err = tr.frozenReport(999, traceStop{pid: 11, status: covBStopped(unix.SIGTRAP, unix.PTRACE_EVENT_STOP)})
	if err != nil || report || !interrupted.synthetic || len(tr.queue) != 0 {
		t.Fatalf("interrupted task = %v, %v, synthetic %v, queue %+v", report, err, interrupted.synthetic, tr.queue)
	}
	ordinary := &traceTask{pid: 12, group: 10}
	tr.tasks[12] = ordinary
	report, err = tr.frozenReport(999, traceStop{pid: 12, status: covBStopped(unix.SIGTRAP, 0)})
	if err != nil || report || !ordinary.queued || len(tr.queue) != 1 {
		t.Fatalf("ordinary stop = %v, %v, queued %v, queue %+v", report, err, ordinary.queued, tr.queue)
	}
	report, err = tr.frozenReport(42, traceStop{pid: 42, status: covBExited(0)})
	if err != nil || !report {
		t.Fatalf("exit of the active task = %v, %v, want it reported", report, err)
	}
}

func TestDispatch__RoutesSyntheticStopsByTrapCause(t *testing.T) {
	const ghost = 1 << 30
	newTracer := func() *tracer {
		return &tracer{
			tasks:         map[int]*traceTask{ghost: {pid: ghost}},
			decisions:     map[int]execDecision{},
			reverseGroups: map[int]bool{},
			policy:        &execPolicy{},
		}
	}
	if err := newTracer().dispatch(traceStop{pid: ghost, status: covBStopped(unix.SIGTRAP, unix.PTRACE_EVENT_SECCOMP)}); err == nil {
		t.Fatal("a seccomp stop without syscall information was dispatched")
	}
	for _, cause := range []int{unix.PTRACE_EVENT_FORK, unix.PTRACE_EVENT_CLONE, unix.PTRACE_EVENT_VFORK_DONE} {
		if err := newTracer().dispatch(traceStop{pid: ghost, status: covBStopped(unix.SIGTRAP, cause)}); err != nil {
			t.Errorf("dispatch of trap cause %d: %v", cause, err)
		}
	}
	vfork := newTracer()
	if err := vfork.dispatch(traceStop{pid: ghost, status: covBStopped(unix.SIGTRAP, unix.PTRACE_EVENT_VFORK)}); err != nil {
		t.Fatalf("dispatch of vfork: %v", err)
	}
	if !vfork.tasks[ghost].vfork {
		t.Error("a vfork event did not mark its task")
	}
	newborn := newTracer()
	newborn.tasks[ghost].newborn = true
	if err := newborn.dispatch(traceStop{pid: ghost, status: covBStopped(unix.SIGTRAP, unix.PTRACE_EVENT_STOP)}); err != nil {
		t.Fatalf("dispatch of a newborn stop: %v", err)
	}
	if newborn.tasks[ghost].newborn {
		t.Error("a newborn stop left the task marked newborn")
	}
	exec := newTracer()
	if err := exec.dispatch(traceStop{pid: ghost, status: covBStopped(unix.SIGTRAP, unix.PTRACE_EVENT_EXEC)}); err == nil {
		t.Fatal("an exec event without a recorded decision was dispatched")
	}
	if err := newTracer().dispatch(traceStop{pid: ghost, status: covBStopped(unix.SIGTRAP|0x80, 0)}); err == nil || !strings.Contains(err.Error(), "unexpected ordinary syscall stop") {
		t.Fatalf("ordinary syscall stop = %v", err)
	}
	if err := newTracer().dispatch(traceStop{pid: ghost, status: covBStopped(unix.SIGTERM, 0)}); err != nil {
		t.Errorf("dispatch of a delivered signal: %v", err)
	}
}

func TestNewExecPolicy__RejectsIncompleteClassification(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"guard": filepath.Join(dir, "guard"), "gateway": filepath.Join(dir, "gateway"),
		"script": filepath.Join(dir, "tool"), "interp": filepath.Join(dir, "python3"),
		"mystery": filepath.Join(dir, "mystery"),
	}
	for _, path := range files {
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	guard := assetFor(t, files["guard"], "guard")
	guard.Path = GuardPath
	gateway := assetFor(t, files["gateway"], "gateway")
	gateway.Path = TrampolinePath
	helpers := []execAsset{guard, gateway}
	script := assetFor(t, files["script"], "local")
	interp := assetFor(t, files["interp"], "runtime")

	if _, err := newExecPolicy(&launchSpec{Assets: append(helpers, assetFor(t, files["mystery"], "mystery"))}); err == nil {
		t.Fatal("an unknown native asset class was accepted")
	}
	if _, err := newExecPolicy(&launchSpec{}); err == nil {
		t.Fatal("a policy without the execution helpers was accepted")
	}
	if _, err := newExecPolicy(&launchSpec{
		Assets:  append(helpers, script),
		Scripts: []scriptChain{{Script: files["script"], Interp: files["interp"]}},
	}); err == nil {
		t.Fatal("script metadata without a spelling was accepted")
	}
	if _, err := newExecPolicy(&launchSpec{
		Assets: append(helpers, script, interp),
		Scripts: []scriptChain{{
			Script: files["script"], Interp: files["interp"],
			Spelling: files["interp"], Env: true,
		}},
	}); err == nil {
		t.Fatal("an env script without pinned env metadata was accepted")
	}
	localCopy := interp
	localCopy.Kind = "local"
	upgraded, err := newExecPolicy(&launchSpec{Assets: append(helpers, interp, localCopy)})
	if err != nil {
		t.Fatalf("classify a local alias of a runtime inode: %v", err)
	}
	if got := upgraded.identities[assetID(interp)]; got.Kind != "local" {
		t.Errorf("identity classification = %q, want the local declaration to win", got.Kind)
	}
	gone := assetFor(t, files["mystery"], "local")
	if err := os.Remove(files["mystery"]); err != nil {
		t.Fatal(err)
	}
	if _, err := pinnedExecPolicy(&launchSpec{Assets: []execAsset{gone}}); err == nil {
		t.Fatal("a pinned asset whose inode vanished was accepted")
	}
}

func TestPathIdentity__ReportsModeAndRefusesMissingPaths(t *testing.T) {
	dir := t.TempDir()
	if _, mode, err := pathIdentity(dir); err != nil || mode&unix.S_IFMT != unix.S_IFDIR {
		t.Fatalf("directory identity = %#o, %v", mode, err)
	}
	if _, _, err := pathIdentity(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("a missing path was identified")
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	id, mode, err := pathIdentity(file)
	if err != nil {
		t.Fatal(err)
	}
	if mode&unix.S_IFMT != unix.S_IFREG || id != assetID(assetFor(t, file, "local")) {
		t.Errorf("file identity = %v %#o", id, mode&unix.S_IFMT)
	}
}

func TestSeizeThread__ReportsFailureForUnreachablePID(t *testing.T) {
	if err := seizeThread(1 << 30); err == nil || !strings.Contains(err.Error(), "ptrace seize thread") {
		t.Fatalf("seizing an unreachable pid = %v", err)
	}
}

func TestNote__RecordsExitAndCloneReportsWithoutALiveTracee(t *testing.T) {
	const ghost = 1 << 30
	newTracer := func() *tracer {
		return &tracer{
			tasks:         map[int]*traceTask{},
			permits:       map[int]scriptPermit{},
			decisions:     map[int]execDecision{},
			reverseGroups: map[int]bool{},
			reverseStatus: map[int]chan int{},
			server:        &gatewayServer{},
		}
	}
	entry := newTracer()
	entry.entry = 100
	entry.tasks[100] = &traceTask{pid: 100, group: 100}
	live, err := entry.note(traceStop{pid: 100, status: covBExited(7)})
	if err != nil || !live {
		t.Fatalf("entry exit report = %v, %v", live, err)
	}
	if !entry.entryExited || entry.code != 7 {
		t.Errorf("entry status = exited %v code %d, want 7", entry.entryExited, entry.code)
	}
	if entry.timer != nil {
		entry.timer.Stop()
	}

	reverse := newTracer()
	status := make(chan int, 1)
	reverse.reverseGroups[ghost] = true
	reverse.reverseStatus[ghost] = status
	if _, err := reverse.note(traceStop{pid: ghost, status: covBExited(3)}); err != nil {
		t.Fatalf("reverse group exit: %v", err)
	}
	select {
	case code := <-status:
		if code != 3 {
			t.Errorf("reverse status = %d, want 3", code)
		}
	default:
		t.Fatal("reverse status was not delivered to the waiting caller")
	}
	if reverse.reverseGroups[ghost] {
		t.Error("a reverse group registration survived its exit")
	}

	clone := newTracer()
	clone.tasks[ghost] = &traceTask{pid: ghost}
	live, err = clone.note(traceStop{pid: ghost, status: covBStopped(unix.SIGTRAP, unix.PTRACE_EVENT_FORK)})
	if err != nil || live {
		t.Fatalf("clone event for a vanished task = %v, %v", live, err)
	}
	if _, ok := clone.tasks[ghost]; ok {
		t.Error("a task whose clone event could not be read stayed registered")
	}

	stopped := newTracer()
	live, err = stopped.note(traceStop{pid: ghost, status: covBStopped(unix.SIGTRAP, 0)})
	if err != nil || !live || !stopped.tasks[ghost].stopped {
		t.Fatalf("stopped report without a readable group = %v, %v, task %+v", live, err, stopped.tasks[ghost])
	}

	vfork := newTracer()
	vfork.tasks[ghost] = &traceTask{pid: ghost, vfork: true}
	if _, err := vfork.note(traceStop{pid: ghost, status: covBStopped(unix.SIGTRAP, unix.PTRACE_EVENT_VFORK_DONE)}); err != nil {
		t.Fatalf("vfork completion: %v", err)
	}
	if vfork.tasks[ghost].vfork {
		t.Error("vfork completion left the task marked in vfork")
	}
}

func TestReleaseFrozen__ListensForTasksThatWereAlreadyListening(t *testing.T) {
	const ghost = 1 << 30
	task := &traceTask{pid: ghost, stopped: true, synthetic: true, listening: true}
	tr := &tracer{tasks: map[int]*traceTask{ghost: task}}
	if err := tr.releaseFrozen(999); err != nil {
		t.Fatalf("release a listening task: %v", err)
	}
	if !task.listening {
		t.Error("a listening task was resumed instead of kept in listen mode")
	}
}

func TestSessionReport__ForwardsStoppedReportsAndDropsVanishedOnes(t *testing.T) {
	const ghost = 1 << 30
	tr := &tracer{
		tasks:         map[int]*traceTask{ghost: {pid: ghost}},
		permits:       map[int]scriptPermit{},
		decisions:     map[int]execDecision{},
		reverseGroups: map[int]bool{},
		server:        &gatewayServer{},
	}
	if err := tr.sessionReport(traceStop{pid: ghost, status: covBStopped(unix.SIGTRAP, 0)}, false); err != nil {
		t.Fatalf("stopped report dispatch: %v", err)
	}
	clone := &tracer{
		tasks:         map[int]*traceTask{ghost: {pid: ghost}},
		permits:       map[int]scriptPermit{},
		decisions:     map[int]execDecision{},
		reverseGroups: map[int]bool{},
		server:        &gatewayServer{},
	}
	if err := clone.sessionReport(traceStop{pid: ghost, status: covBStopped(unix.SIGTRAP, unix.PTRACE_EVENT_FORK)}, false); err != nil {
		t.Fatalf("invalidated report: %v", err)
	}
}

func TestCompleteExec__RejectsCommittedVectorsThatDifferFromTheDecision(t *testing.T) {
	if _, _, err := committedVectors(os.Getpid()); err != nil {
		t.Skipf("the running process exposes no readable vectors: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tr := &tracer{
		policy:    &execPolicy{},
		tasks:     map[int]*traceTask{},
		decisions: map[int]execDecision{9: {expected: assetFor(t, exe, "gateway"), argv: []string{"not-the-committed-argv"}}},
	}
	if err := tr.completeExec(os.Getpid(), 9); err == nil || !strings.Contains(err.Error(), "committed argv differs") {
		t.Fatalf("a decision with a different argv was accepted: %v", err)
	}
}

func TestCompleteExec__AcceptsTheCommittedProcessVectors(t *testing.T) {
	covBRequireCommittedVectors(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	group := os.Getpid()
	tr := &tracer{
		policy: &execPolicy{},
		tasks:  map[int]*traceTask{group: {pid: group, group: group}},
		decisions: map[int]execDecision{group: {
			expected: assetFor(t, exe, "gateway"),
			argv:     os.Args,
			env:      os.Environ(),
		}},
	}
	if err := tr.completeExec(group, group); err != nil {
		t.Fatalf("the committed image and vectors were rejected: %v", err)
	}
	if _, ok := tr.decisions[group]; ok {
		t.Error("a committed decision survived validation")
	}
}

type covBNonSyscallSignal struct{}

func (covBNonSyscallSignal) String() string { return "covb-non-kernel-signal" }
func (covBNonSyscallSignal) Signal()        {}

func TestHandleSignalAndServiceSignals__IgnoreNonKernelSignals(t *testing.T) {
	tr := &tracer{signals: make(chan os.Signal, 1)}
	tr.handleSignal(covBNonSyscallSignal{})
	tr.signals <- covBNonSyscallSignal{}
	tr.serviceSignals()
	select {
	case sig := <-tr.signals:
		t.Fatalf("queued signal %v was not serviced", sig)
	default:
	}
}

func TestCompleteExec__RejectsMismatchedEnvironmentAndScriptRequest(t *testing.T) {
	covBRequireCommittedVectors(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	group := os.Getpid()
	asset := assetFor(t, exe, "gateway")
	newTracer := func(decision execDecision) *tracer {
		decision.expected = asset
		return &tracer{
			policy:    &execPolicy{},
			tasks:     map[int]*traceTask{group: {pid: group, group: group}},
			decisions: map[int]execDecision{group: decision},
		}
	}
	env := newTracer(execDecision{argv: os.Args, env: []string{"RSBX_COVB_ENV=1"}})
	if err := env.completeExec(group, group); err == nil || !strings.Contains(err.Error(), "committed environment differs") {
		t.Fatalf("a different committed environment was accepted: %v", err)
	}
	script := newTracer(execDecision{
		script: &scriptImagePlan{prefix: []string{"/pinned-interpreter"}},
		env:    os.Environ(),
	})
	if err := script.completeExec(group, group); err == nil || !strings.Contains(err.Error(), "kernel interpreter argv differs") {
		t.Fatalf("a different kernel interpreter argv was accepted: %v", err)
	}
}

// TestTracer__EntryExitArmsTheEscalationDeadline pins the entry-exit
// cleanup schedule: the session wind-down signal runs at once (its production
// implementation spares protected proxies), and the only escalation point is
// the exact t0+28s deadline from the shared monotonic clock, never the
// ordinary session grace.
func TestTracer__EntryExitArmsTheEscalationDeadline(t *testing.T) {
	clk := &testClock{ns: int64(1000 * time.Second)}
	c := newHandbackCoordinator(clk.now, -1)
	c.foregroundFn = func(int) bool { return true }
	c.register(201)
	winds := 0
	tr := &tracer{
		entry: 200, hb: c, hbEvents: make(chan handbackEvent),
		server: &gatewayServer{},
		tasks:  map[int]*traceTask{}, permits: map[int]scriptPermit{},
		decisions: map[int]execDecision{},
		windDown:  func() { winds++ },
	}
	defer func() {
		if tr.timer != nil {
			tr.timer.Stop()
		}
	}()
	if _, err := tr.note(traceStop{pid: 200, status: covBExited(23)}); err != nil {
		t.Fatal(err)
	}
	if winds != 1 {
		t.Fatalf("entry exit produced %d wind-downs, want 1 immediate (others must not be delayed)", winds)
	}
	if !tr.escalation {
		t.Fatal("entry exit did not arm the t0+28s escalation")
	}
	if remain := time.Until(tr.deadline); remain < 27*time.Second || remain > 29*time.Second {
		t.Fatalf("escalation deadline in %v, want t0+28s", remain)
	}
	if !c.hasT0 || c.t0 != clk.ns || c.entryStatus != 23 {
		t.Fatalf("entry exit not recorded at t0: %+v (%d)", c, c.t0)
	}
	// The proxy's own exit settles it; a later descendant exit does not
	// repeat the wind-down.
	if _, err := tr.note(traceStop{pid: 201, status: covBExited(0)}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.note(traceStop{pid: 202, status: covBExited(0)}); err != nil {
		t.Fatal(err)
	}
	if winds != 1 {
		t.Fatalf("later exits repeated the wind-down: %d", winds)
	}
}

// TestTracer__EscalationConsumesReadyExitsFirst pins the t0+28s escalation
// order: exit events already available are applied before the escalation
// decision; only still-live registered proxy instances are SIGKILLed, and a
// taken-over unsettled target registers the wind-down timeout.
func TestTracer__EscalationConsumesReadyExitsFirst(t *testing.T) {
	t.Run("ready-exit-wins", func(t *testing.T) {
		clk := &testClock{ns: int64(1000 * time.Second)}
		c := newHandbackCoordinator(clk.now, -1)
		c.openPidfd = fakePidfdOpen
		c.foregroundFn = func(int) bool { return true }
		e := c.register(300)
		c.handleEvent(handbackEvent{kind: handbackConnect, pid: 300, conn: &fakePeer{}})
		peer := c.regs[300].conn.(*fakePeer)
		c.handleEvent(handbackEvent{kind: handbackMessage, pid: 300, conn: peer, msg: frameTakeover, payload: handbackIDPayload(e.id)})
		c.entryExit(23, clk.ns)
		tr := &tracer{
			entry: 200, hb: c, hbEvents: make(chan handbackEvent), server: &gatewayServer{},
			tasks: map[int]*traceTask{}, permits: map[int]scriptPermit{}, decisions: map[int]execDecision{},
			reports: make(chan traceStop, 4), done: make(chan error, 1),
			signals: make(chan os.Signal, 1), waitDone: make(chan struct{}),
		}
		tr.reports <- traceStop{pid: 300, status: covBExited(0)}
		if err := tr.escalateProxies(); err != nil {
			t.Fatal(err)
		}
		if c.timeout {
			t.Fatal("timeout registered although the proxy's ready exit was consumed first")
		}
		if len(c.regs) != 0 {
			t.Fatal("the ready exit did not settle the registration")
		}
		final, _ := c.finalOutcome(23)
		if final.category != handbackCategoryNormal || final.status != 23 {
			t.Fatalf("final = %+v, want ordinary 23", final)
		}
	})
	t.Run("live-proxy-killed-and-timeout-registered", func(t *testing.T) {
		entry := exec.Command("/bin/sleep", "30")
		if err := entry.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = entry.Process.Kill()
			_, _ = entry.Process.Wait()
		}()
		clk := &testClock{ns: int64(1000 * time.Second)}
		c := newHandbackCoordinator(clk.now, -1)
		c.foregroundFn = func(int) bool { return true }
		e := c.register(entry.Process.Pid)
		peer := &fakePeer{}
		c.handleEvent(handbackEvent{kind: handbackConnect, pid: entry.Process.Pid, conn: peer})
		c.handleEvent(handbackEvent{kind: handbackMessage, pid: entry.Process.Pid, conn: peer, msg: frameTakeover, payload: handbackIDPayload(e.id)})
		c.entryExit(23, clk.ns)
		tr := &tracer{
			entry: 200, hb: c, hbEvents: make(chan handbackEvent), server: &gatewayServer{},
			tasks: map[int]*traceTask{}, permits: map[int]scriptPermit{}, decisions: map[int]execDecision{},
			reports: make(chan traceStop, 4), done: make(chan error, 1),
			signals: make(chan os.Signal, 1), waitDone: make(chan struct{}),
		}
		if err := tr.escalateProxies(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- entry.Wait() }()
		select {
		case err := <-done:
			ws, _ := entry.ProcessState.Sys().(syscall.WaitStatus)
			if err == nil || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
				t.Fatalf("escalation did not SIGKILL the live proxy: %v %v", err, ws)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("escalation did not kill the live registered proxy")
		}
		if !c.timeout {
			t.Fatal("escalation of a taken-over unsettled proxy did not register the wind-down timeout")
		}
		final, decided := c.finalOutcome(23)
		if !decided || final.category != handbackCategoryTimeout || final.status != 125 {
			t.Fatalf("final = (%+v, %v), want timeout 125", final, decided)
		}
	})
}

// TestTracer__WindDownIsImmediateAndOnce confirms the entry's exit runs the
// wind-down once and a descendant's exit never repeats it.
func TestTracer__WindDownIsImmediateAndOnce(t *testing.T) {
	winds := 0
	tr := &tracer{
		entry: 200, server: &gatewayServer{},
		tasks: map[int]*traceTask{}, permits: map[int]scriptPermit{}, decisions: map[int]execDecision{},
		windDown: func() { winds++ },
	}
	if _, err := tr.note(traceStop{pid: 200, status: covBExited(0)}); err != nil {
		t.Fatal(err)
	}
	if winds != 1 {
		t.Fatalf("entry exit produced %d wind-downs, want 1", winds)
	}
	if _, err := tr.note(traceStop{pid: 201, status: covBExited(0)}); err != nil {
		t.Fatal(err)
	}
	if winds != 1 {
		t.Fatalf("a descendant exit repeated the wind-down: %d", winds)
	}
}

// TestTracer__PendingReadyExitIsRecordedThroughProcessReady runs the
// production ready-exit path: reports moved to pending never passed note, so
// they must be recorded there instead of being skipped as already recorded.
func TestTracer__PendingReadyExitIsRecordedThroughProcessReady(t *testing.T) {
	c := newHandbackCoordinator(nil, -1)
	tr := &tracer{
		entry: 200, hb: c, hbEvents: make(chan handbackEvent, 4), server: &gatewayServer{},
		tasks: map[int]*traceTask{200: {pid: 200, group: 200}}, permits: map[int]scriptPermit{}, decisions: map[int]execDecision{},
		windDown: func() {}, reports: make(chan traceStop, 4), done: make(chan error, 1),
		signals: make(chan os.Signal, 1), waitDone: make(chan struct{}),
	}
	defer func() {
		if tr.timer != nil {
			tr.timer.Stop()
		}
	}()
	tr.pending = []traceStop{{pid: 200, status: covBExited(23)}}
	if err := tr.processReadyExitReports(); err != nil {
		t.Fatal(err)
	}
	if !tr.entryExited || tr.code != 23 {
		t.Fatalf("pending entry exit = (exited %v, code %d), want true 23", tr.entryExited, tr.code)
	}
	if !c.hasT0 || c.entryStatus != 23 {
		t.Fatalf("pending ready exit did not record t0 (hasT0=%v status=%d)", c.hasT0, c.entryStatus)
	}
}

// TestTracer__OrdinaryDeadlineIsReplacedByEntryEscalation pins that a grace
// timer already armed by a terminating signal cannot block the t0+28s
// escalation for protected proxy instances.
func TestTracer__OrdinaryDeadlineIsReplacedByEntryEscalation(t *testing.T) {
	c := newHandbackCoordinator(nil, -1)
	c.entryExit(23, HandbackMonoNow())
	tr := &tracer{
		hb: c, server: &gatewayServer{},
		tasks: map[int]*traceTask{}, permits: map[int]scriptPermit{}, decisions: map[int]execDecision{},
	}
	defer func() {
		if tr.timer != nil {
			tr.timer.Stop()
		}
	}()
	tr.armDeadline()
	if tr.escalation || tr.deadline.IsZero() {
		t.Fatal("ordinary signal deadline was not armed as the ordinary timer")
	}
	tr.armEntryDeadline()
	if !tr.escalation {
		t.Fatal("ordinary grace timer blocked the t0+28s escalation")
	}
	if remain := time.Until(tr.deadline); remain < 27*time.Second || remain > 29*time.Second {
		t.Fatalf("escalation deadline in %v, want t0+28s", remain)
	}
}
