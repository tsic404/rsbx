//go:build linux && (amd64 || arm64)

package sandbox

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestTraceSyscallInfoNativeABI__ExposesExecNumbers(t *testing.T) {
	info := traceSyscallInfo{Op: unix.PTRACE_SYSCALL_INFO_SECCOMP, Arch: traceAuditArch}
	info.Data[0] = unix.SYS_EXECVE
	if info.Op != unix.PTRACE_SYSCALL_INFO_SECCOMP || info.Arch != traceAuditArch || info.number() != unix.SYS_EXECVE {
		t.Fatal("native exec seccomp stop not recognized")
	}
	info.Data[0] = unix.SYS_EXECVEAT
	if info.number() != unix.SYS_EXECVEAT {
		t.Fatal("native execveat seccomp stop not recognized")
	}
}

func TestTraceReaderCorruptMemory__ReturnsError(t *testing.T) {
	reader := traceReader{pid: 1 << 30, remaining: maxExecBytes}
	if got, err := reader.vector(0); err != nil || got != nil {
		t.Fatalf("null vector = %v, %v", got, err)
	}
	reader = traceReader{pid: 1 << 30, remaining: maxExecBytes}
	if _, err := reader.string(1, maxExecPath); err == nil {
		t.Fatal("unmapped trace memory read accepted")
	}
}

func TestImageBoundsStat__ParsesRangesAndRejectsTruncation(t *testing.T) {
	if _, err := imageBounds([]byte("1234 (odd)comm)) S")); err == nil {
		t.Fatal("short process stat accepted")
	}
	// /proc/PID/stat fields: 1 pid, 2 comm, 3 state, ... 48 arg_start,
	// 49 arg_end, 50 env_start, 51 env_end. The parser strips the pid and
	// parenthesised comm, so its index 0 is kernel field 3 and its indexes
	// 45..48 are kernel fields 48..51.
	//
	// This fixture keeps the combined "pid (comm)" prefix at index 0, so
	// fixture index k holds kernel field k+2: kernel field 48 lands at
	// fixture index 46, not 45.
	fields := []string{"42 (a)b)c)"}
	for i := 3; i <= 51; i++ {
		fields = append(fields, fmt.Sprint(i))
	}
	if len(fields)-1 < 49 {
		t.Fatalf("fixture has %d post-comm fields, need at least 49", len(fields)-1)
	}
	fields[46], fields[47], fields[48], fields[49] = "1000", "1100", "2000", "2100"
	bounds, err := imageBounds([]byte(strings.Join(fields, " ")))
	if err != nil {
		t.Fatal(err)
	}
	if bounds != [4]uint64{1000, 1100, 2000, 2100} {
		t.Fatalf("bounds %v", bounds)
	}
	// A record that stops before arg_start must be rejected rather than
	// reading zero-valued bounds out of a shorter field list.
	if _, err := imageBounds([]byte(strings.Join(fields[:46], " "))); err == nil {
		t.Fatal("stat truncated before the argument bounds accepted")
	}
}

func TestNULVector__PreservesEmptyFieldsAndRejectsUnterminated(t *testing.T) {
	got, err := nulVector([]byte("\x00\xff\x00end\x00"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"", "\xff", "end"}) {
		t.Fatalf("vector %q", got)
	}
	if _, err := nulVector([]byte("unterminated")); err == nil {
		t.Fatal("unterminated vector accepted")
	}
}

func TestExecMemoryRelocate__PreservesPathAndVectors(t *testing.T) {
	argv := []string{"custom-zero", "a\xffb", ""}
	memory, err := newExecMemory("/project/tool", argv, nil)
	if err != nil {
		t.Fatal(err)
	}
	zero := uint64(1 << 40)
	memory.relocate(zero, argv, nil)
	if got := string(memory.bytes[:len("/project/tool")]); got != "/project/tool" {
		t.Fatalf("path %q", got)
	}
	if got := binary.LittleEndian.Uint64(memory.bytes[memory.argvOffset:]); got != zero+uint64(memory.envOffset)+8 {
		t.Fatalf("argv0 address %#x", got)
	}
	if binary.LittleEndian.Uint64(memory.bytes[memory.argvOffset+3*8:]) != 0 ||
		binary.LittleEndian.Uint64(memory.bytes[memory.envOffset:]) != 0 {
		t.Fatal("vector terminators are missing")
	}
	if err := memory.retarget(1<<30, "/x"); err == nil {
		t.Fatal("untraceable retarget accepted")
	}
	if _, err := newExecMemory(string(make([]byte, maxExecPath)), nil, nil); err != unix.ENAMETOOLONG {
		t.Fatalf("oversized path error %v", err)
	}
}

func TestATFDCWDArgument__IsSignExtendedNegative(t *testing.T) {
	// unix.AT_FDCWD is -100. The kernel takes the sign-extended 64-bit
	// two's-complement form, which is ^uint64(99); convert at run time so
	// the negative value is never a compile-time uint64 constant.
	var cwd = int64(unix.AT_FDCWD)
	if atFDCWDArgument != uint64(cwd) || atFDCWDArgument>>63 == 0 {
		t.Fatalf("AT_FDCWD argument %#x", atFDCWDArgument)
	}
}

func TestTraceSyscallInstruction__IsSingleNativeInstruction(t *testing.T) {
	if len(traceSyscallInstruction) == 0 || len(traceSyscallInstruction) > 4 {
		t.Fatal("syscall instruction encoding must be one native instruction")
	}
	if os.Getpagesize() < 4096 {
		t.Fatal("page assumption does not hold")
	}
}

func TestStrayInjectionEvent__KeepsSignalCauses(t *testing.T) {
	// A stop whose signal is not SIGTRAP carries no ptrace event code, which
	// TrapCause reports as a negative value. SIGURG and the other ordinary
	// signals a busy session receives must restart the injected call rather
	// than fail the launch; they are queued for the next resume instead.
	for _, cause := range []int{-1, -2, 0} {
		if strayInjectionEvent(cause) {
			t.Fatalf("cause %d treated as a stray ptrace event", cause)
		}
	}
	// A real ptrace event other than PTRACE_EVENT_STOP means a second event
	// arrived while the injected call was in flight, which is fatal.
	for _, cause := range []int{unix.PTRACE_EVENT_SECCOMP, unix.PTRACE_EVENT_EXEC, unix.PTRACE_EVENT_FORK} {
		if !strayInjectionEvent(cause) {
			t.Fatalf("ptrace event %d accepted during injection", cause)
		}
	}
	if strayInjectionEvent(unix.PTRACE_EVENT_STOP) {
		t.Fatal("PTRACE_EVENT_STOP treated as a stray ptrace event")
	}
}

func TestEntryBootstrapExec__NeedsEntryGroupWithoutDecision(t *testing.T) {
	decision := execDecision{expected: execAsset{Path: GuardPath}}
	// The supervisor's own exec of the guard is reported for the entry group
	// before any decision exists. It is the only such report accepted.
	tracer := &tracer{entry: 11, decisions: map[int]execDecision{}}
	if !tracer.entryBootstrapExec(11) {
		t.Fatal("bootstrap exec of the entry group rejected")
	}
	if tracer.entryBootstrapExec(12) {
		t.Fatal("exec of a non-entry group accepted as the bootstrap exec")
	}
	// Once a decision is recorded for the entry group, the same report shape
	// is the guard's own exec of the entry program and must be validated
	// against that decision, never waved through.
	tracer.decisions[11] = decision
	if tracer.entryBootstrapExec(11) {
		t.Fatal("exec with a recorded decision accepted as the bootstrap exec")
	}
}

// deadTraceePID lies outside the kernel's PID range, so a ptrace request that
// names it answers ESRCH — the same answer a tracee destroyed between its wait
// report and PTRACE_GETEVENTMSG produces.
const deadTraceePID = 1 << 22

func ptraceEventStop(cause int) unix.WaitStatus {
	return unix.WaitStatus(0x7f | (int(unix.SIGTRAP) << 8) | (cause << 16))
}

func exitReport(code int) unix.WaitStatus { return unix.WaitStatus(code << 8) }

func reportTracer(entry int) *tracer {
	return &tracer{
		tasks:         map[int]*traceTask{},
		permits:       map[int]scriptPermit{},
		decisions:     map[int]execDecision{},
		server:        &gatewayServer{requests: map[int][]byte{}},
		reverseGroups: map[int]bool{},
		reverseStatus: map[int]chan int{},
		entry:         entry,
	}
}

// A wait report whose tracee was destroyed while its clone event was being read
// ends only that tracee's bookkeeping. The freeze loop used to dereference the
// registration note had just dropped and aborted the session with a panic
// instead of continuing with the tasks that remain.
func TestInvalidatedReportDuringFreeze__KeepsSessionAndDropsTask(t *testing.T) {
	const active = 4242
	tr := reportTracer(active)
	tr.tasks[deadTraceePID] = &traceTask{pid: deadTraceePID, group: deadTraceePID}

	ended, err := tr.frozenReport(active, traceStop{pid: deadTraceePID, status: ptraceEventStop(unix.PTRACE_EVENT_VFORK)})
	if err != nil {
		t.Fatalf("invalidated report ended the freeze with an error: %v", err)
	}
	if ended {
		t.Fatal("invalidated report ended the frozen session")
	}
	if _, ok := tr.tasks[deadTraceePID]; ok {
		t.Fatal("invalidated report kept a registration that no longer exists")
	}
	if len(tr.queue) != 0 {
		t.Fatalf("invalidated report was queued for dispatch: %v", tr.queue)
	}
	if tr.code != 0 || tr.entryExited {
		t.Fatalf("invalidated report changed the entry status: code=%d exited=%v", tr.code, tr.entryExited)
	}

	// The freeze keeps serving the session: the entry's own exit report still
	// ends it, with the entry's status.
	ended, err = tr.frozenReport(active, traceStop{pid: active, status: exitReport(17)})
	if err != nil {
		t.Fatalf("freeze after an invalidated report: %v", err)
	}
	if !ended {
		t.Fatal("the entry's own exit report did not end the frozen session")
	}
	if tr.code != 17 || !tr.entryExited {
		t.Fatalf("entry status after the invalidated report = %d (exited %v), want 17", tr.code, tr.entryExited)
	}
}

// The main loop has the same contract: an invalidated report is consumed and
// dropped, dispatch is never handed a task that no longer exists, and the
// session's status still comes from the entry.
func TestInvalidatedReportDuringDispatch__KeepsEntryStatus(t *testing.T) {
	const entry = 4242
	tr := reportTracer(entry)
	tr.tasks[deadTraceePID] = &traceTask{pid: deadTraceePID, group: deadTraceePID}
	tr.code, tr.entryExited = 9, true // the entry's own status was recorded earlier

	if err := tr.sessionReport(traceStop{pid: deadTraceePID, status: ptraceEventStop(unix.PTRACE_EVENT_VFORK)}, false); err != nil {
		t.Fatalf("invalidated report ended the session: %v", err)
	}
	if _, ok := tr.tasks[deadTraceePID]; ok {
		t.Fatal("invalidated report kept a registration that no longer exists")
	}
	if tr.code != 9 {
		t.Fatalf("invalidated report changed the entry status to %d, want 9", tr.code)
	}

	// Dispatch still serves live reports: a vfork-done report reaches the
	// handler and clears its flag instead of dereferencing a missing task.
	const live = 5150
	tr.tasks[live] = &traceTask{pid: live, group: live, vfork: true}
	if err := tr.sessionReport(traceStop{pid: live, status: ptraceEventStop(unix.PTRACE_EVENT_VFORK_DONE)}, false); err != nil {
		t.Fatalf("dispatch after an invalidated report: %v", err)
	}
	if task := tr.tasks[live]; task == nil || task.stopped || task.vfork {
		t.Fatalf("live report was not dispatched: %+v", task)
	}
}

// A terminal wait error is captured after every earlier report. A receiver
// that let the error win the race would drop an exit report, and the entry
// program's status is recorded only from its report: the session would end
// with a status the caller never observed.
func TestBufferedReportBeforeTerminalWaitError__KeepsReportThenError(t *testing.T) {
	// Both channels are ready when receive starts, so a sender that let the
	// select choose the error would drop the exit roughly half the time.
	// Repeating the race makes the outcome deterministic: every round must
	// still deliver the report first.
	for round := 0; round < 64; round++ {
		tr := reportTracer(4242)
		tr.reports = make(chan traceStop, 4)
		tr.done = make(chan error, 1)
		tr.waitDone = make(chan struct{})
		tr.reports <- traceStop{pid: 4242, status: exitReport(7)}
		tr.done <- unix.ECHILD

		s, err := tr.receive()
		if err != nil || s.pid != 4242 || !s.status.Exited() || s.status.ExitStatus() != 7 {
			t.Fatalf("round %d first report = %+v, %v; want the buffered exit with status 7", round, s, err)
		}
		if _, err := tr.receive(); !errors.Is(err, unix.ECHILD) {
			t.Fatalf("round %d after buffered reports: %v, want ECHILD", round, err)
		}
	}
}

// The grace timer is one-shot: a second terminating signal arrives while the
// session is already winding down and must not extend the deadline, or a
// descendant could keep the session alive by signalling it repeatedly.
func TestSecondTerminatingSignalDuringGrace__KeepsFirstDeadline(t *testing.T) {
	tr := reportTracer(4242)
	tr.armDeadline()
	first, firstC := tr.deadline, tr.deadlineC
	if first.IsZero() || firstC == nil {
		t.Fatal("terminating signal did not arm the grace timer")
	}
	time.Sleep(5 * time.Millisecond)
	tr.armDeadline()
	if !tr.deadline.Equal(first) || tr.deadlineC != firstC {
		t.Fatalf("a later terminating signal moved the deadline from %v to %v", first, tr.deadline)
	}
}

// A tracee that a fatal signal destroyed can be reaped before the supervisor
// reads its /proc entry. Procfs then answers ESRCH or ENOENT, and both mean
// the same thing: the interception lost its subject. Treating either as a
// supervisor fault would turn a normal signal death into a failed session.
func TestTraceeVanished__CoversReapedProcEntries(t *testing.T) {
	reaped := fmt.Errorf("read /proc/4242/status: %w", unix.ESRCH)
	if !traceeVanished(reaped) {
		t.Fatal("procfs ESRCH for a reaped tracee not recognized as a vanished task")
	}
	if !traceeVanished(&os.PathError{Op: "open", Path: "/proc/4242/status", Err: unix.ENOENT}) {
		t.Fatal("missing proc entry not recognized as a vanished task")
	}
	if !traceeVanished(fmt.Errorf("read committed executable identity: %w", unix.ESRCH)) {
		t.Fatal("wrapped identity read failure not recognized as a vanished task")
	}
	if traceeVanished(unix.EACCES) || traceeVanished(nil) {
		t.Fatal("a readable but denied proc entry treated as a vanished task")
	}
}
