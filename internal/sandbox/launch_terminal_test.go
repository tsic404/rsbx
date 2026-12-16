//go:build linux

package sandbox

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"rsbx/internal/pty"
)

// TestRestoreLaunchTerminal__HandbackFailureTouchesNothing pins the client's
// decision without a session: a latched handover failure must return before
// any terminal operation, which an unusable descriptor proves, while an
// ordinary end (including an entry that exited 125 itself) still restores the
// group.
func TestRestoreLaunchTerminal__UnusableDescriptor(t *testing.T) {
	plan := &Plan{}
	if err := plan.restoreLaunchTerminal(-1, 0); err == nil {
		t.Fatal("restoring an unusable descriptor did not attempt the terminal ioctl")
	}
}

// TestHandbackMarker__CarriesTheLatchToTheClient pins the channel that tells a
// latched handover failure from an ordinary end: the bytes travel on their own
// descriptor, so the exit status stays free to be the entry's own.
func TestHandbackFinal__CarriesTheCategoryToTheClient(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	writeHandbackFinal(0, handbackFinal{category: handbackCategoryFailed, status: 125}) // below specFD: nothing
	writeHandbackFinal(int(w.Fd()), handbackFinal{category: handbackCategoryTimeout, status: 125})
	w.Close()
	f, ok := readHandbackFinal(r)
	if !ok || f.category != handbackCategoryTimeout || f.status != 125 {
		t.Fatalf("final frame = (%+v, %v), want timeout 125", f, ok)
	}
	emptyR, emptyW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer emptyR.Close()
	emptyW.Close()
	if _, ok := readHandbackFinal(emptyR); ok {
		t.Fatal("a missing final frame was read as a result")
	}
}

const launchProbeEnv = "RSBX_TEST_LAUNCH_TERMINAL"

// TestLaunchTerminalProbe is the session leader that owns a pty as its
// controlling terminal: it reports the front before and after the launcher's
// post-session restore, so a handback failure can be told from a normal exit.
func TestLaunchTerminalProbe(t *testing.T) {
	if os.Getenv(launchProbeEnv) == "" {
		return
	}
	report := os.NewFile(3, "report")
	out := func(format string, args ...any) {
		fmt.Fprintf(report, format+"\n", args...)
	}
	front := func() int {
		group, err := unix.IoctlGetInt(0, unix.TIOCGPGRP)
		if err != nil {
			return -1
		}
		return group
	}
	// Two groups in this session: the one that takes the terminal while the
	// session ends, and the one the launcher restores afterwards.
	start := func() int {
		child := exec.Command("/bin/sleep", "30")
		child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := child.Start(); err != nil {
			out("FAIL child %v", err)
			os.Exit(1)
		}
		group, err := unix.Getpgid(child.Process.Pid)
		if err != nil {
			out("FAIL group %v", err)
			os.Exit(1)
		}
		return group
	}
	held, shell := start(), start()
	defer func() {
		_ = unix.Kill(-held, unix.SIGKILL)
		_ = unix.Kill(-shell, unix.SIGKILL)
	}()
	if err := pty.SetForegroundGroup(0, held); err != nil {
		out("FAIL front %v", err)
		os.Exit(1)
	}
	out("HELD=%d SHELL=%d", held, shell)
	out("BEFORE=%d", front())
	plan := &Plan{}
	// A real handback failure: the client presents the diagnostic once, ends
	// at 125 and performs no terminal ioctl; the front stays where the proxy
	// left it.
	failR, failW, err := os.Pipe()
	if err != nil {
		out("FAIL pipe %v", err)
		os.Exit(1)
	}
	writeHandbackFinal(int(failW.Fd()), handbackFinal{category: handbackCategoryFailed, status: 125, proxyDiagnostic: true})
	failW.Close()
	var diag strings.Builder
	code, finalErr := plan.finishLaunch(0, shell, 0, failR, &diag)
	failR.Close()
	if code != 125 || finalErr != nil || diag.String() != HandbackFailedDiagnostic {
		out("FAIL failed final (%d, %v, %q)", code, finalErr, diag.String())
		os.Exit(1)
	}
	out("AFTER-FAILURE=%d", front())
	// A normal final restores the caller's group.
	normR, normW, err := os.Pipe()
	if err != nil {
		out("FAIL pipe %v", err)
		os.Exit(1)
	}
	writeHandbackFinal(int(normW.Fd()), handbackFinal{category: handbackCategoryNormal, status: 0})
	normW.Close()
	code, finalErr = plan.finishLaunch(0, shell, 0, normR, &strings.Builder{})
	normR.Close()
	if code != 0 || finalErr != nil {
		out("FAIL normal final (%d, %v)", code, finalErr)
		os.Exit(1)
	}
	out("AFTER-RESTORE=%d", front())
	out("DONE")
	os.Exit(0)
}

// TestLaunchMarker__FollowsTheInheritedDescriptors pins the child-side number
// of the handback-result pipe: it follows the sealed spec, the pinned root,
// the asset directory and, when set, the reverse listener.
func TestLaunchMarker__FollowsTheInheritedDescriptors(t *testing.T) {
	spec := &launchSpec{}
	r, w, err := launchMarker(spec, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if spec.MarkerFD != specFD+3 {
		t.Fatalf("marker descriptor = %d, want %d", spec.MarkerFD, specFD+3)
	}
	w.Close()
	withReverse := &launchSpec{}
	reverseR, reverseW, err := launchMarker(withReverse, os.Stdin)
	if err != nil {
		t.Fatal(err)
	}
	defer reverseR.Close()
	if withReverse.MarkerFD != specFD+4 {
		t.Fatalf("marker descriptor with a reverse listener = %d, want %d", withReverse.MarkerFD, specFD+4)
	}
	reverseW.Close()
}

// TestLaunchTerminal__HandbackFailureLeavesTheTerminalAlone checks the client
// side of a failed handover: after the supervisor returns the frozen status the
// launcher neither reads nor moves the terminal, so the state the proxy failed
// in survives and the client keeps 125. A normal exit still restores the
// caller's group.
func TestLaunchTerminal__HandbackFailureLeavesTheTerminalAlone(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a real pseudo-terminal is not a unit test")
	}
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	cmd := exec.Command(exe, "-test.run=TestLaunchTerminalProbe")
	cmd.Env = append(os.Environ(), launchProbeEnv+"=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.ExtraFiles = []*os.File{w}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	w.Close()
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	lines := make(chan string, 16)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(r)
		for scanner.Scan() {
			lines <- scanner.Text()
		}
	}()
	next := func(want string) string {
		t.Helper()
		for line := range lines {
			if strings.HasPrefix(line, "FAIL") {
				t.Fatalf("probe failed: %q", line)
			}
			if strings.HasPrefix(line, want) {
				return line
			}
		}
		t.Fatalf("probe never reported %q", want)
		return ""
	}
	groupOf := func(line string) int {
		t.Helper()
		value := line[strings.IndexByte(line, '=')+1:]
		var group int
		if _, err := fmt.Sscanf(value, "%d", &group); err != nil {
			t.Fatalf("probe line %q: %v", line, err)
		}
		return group
	}
	var held, shell int
	line := next("HELD=")
	if _, err := fmt.Sscanf(line, "HELD=%d SHELL=%d", &held, &shell); err != nil || held <= 0 || shell <= 0 {
		t.Fatalf("probe groups: %q", line)
	}
	before := groupOf(next("BEFORE="))
	afterFailure := groupOf(next("AFTER-FAILURE="))
	if afterFailure != before {
		t.Fatalf("a failed handover moved the terminal: %d became %d", before, afterFailure)
	}
	if afterRestore := groupOf(next("AFTER-RESTORE=")); afterRestore != shell {
		t.Fatalf("a normal exit restored %d, want %d", afterRestore, shell)
	}
	next("DONE")
}

// TestHandbackCancelKillDelay pins the outer cancel fallback: without t0 the
// ordinary 12.5s grace applies; once t0 is known it must cover the supervisor's
// t0+28s escalation and the session cleanup grace before PID 1 is SIGKILLed.
func TestHandbackCancelKillDelay(t *testing.T) {
	const now = int64(1000 * time.Second)
	const base = sessionGrace + handbackCancelSettleMargin
	cases := []struct {
		name       string
		hasT0      bool
		t0         int64
		cleanupEnd int64
		want       time.Duration
	}{
		{"no-t0-ordinary-grace", false, 0, 0, base},
		{"t0-now-covers-escalation-and-cleanup", true, now, 0, 28*time.Second + sessionGrace + handbackCancelSettleMargin},
		{"t0-ten-seconds-ago", true, now - int64(10*time.Second), 0, 18*time.Second + sessionGrace + handbackCancelSettleMargin},
		{"t0-thirty-seconds-ago-falls-back-to-base", true, now - int64(30*time.Second), 0, base},
		{"delayed-escalation-follows-actual-cleanup-endpoint", true, now, now + int64(41*time.Second), 41*time.Second + handbackCancelSettleMargin},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := handbackCancelKillDelay(tc.hasT0, tc.t0, tc.cleanupEnd, now); got != tc.want {
				t.Fatalf("delay = %v, want %v", got, tc.want)
			}
		})
	}
}

type fakeLaunchKillTimer struct {
	ch      chan time.Time
	resets  chan<- time.Duration
	gate    chan struct{}
	release chan struct{}
	stops   chan struct{}
	once    sync.Once
}

func (f *fakeLaunchKillTimer) Channel() <-chan time.Time {
	if f.gate != nil {
		f.once.Do(func() {
			close(f.gate)
			<-f.release
		})
	}
	return f.ch
}
func (f *fakeLaunchKillTimer) Stop() bool {
	if f.stops != nil {
		select {
		case f.stops <- struct{}{}:
		default:
		}
	}
	return true
}
func (f *fakeLaunchKillTimer) Reset(d time.Duration) bool {
	select {
	case <-f.ch:
	default:
	}
	f.resets <- d
	return true
}

// TestLaunchCancel__FollowsTheHandbackBudget drives the production outer
// supervisor watcher and t0 pipe reader against a real child process. Once
// the supervisor reports t0, cancellation must not schedule the 12.5s PID 1
// SIGKILL: the timer is set (or extended) to cover t0+28s plus cleanup, and
// the child stays alive until that budget expires.
func TestLaunchCancel__FollowsTheHandbackBudget(t *testing.T) {
	const base = sessionGrace + handbackCancelSettleMargin
	startSupervisor := func(t *testing.T) *exec.Cmd {
		t.Helper()
		cmd := exec.Command("/bin/sh", "-c", "trap '' TERM INT HUP; echo ready; while :; do sleep 1; done")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(out).ReadString('\n')
		if err != nil || strings.TrimSpace(line) != "ready" {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Wait()
			t.Fatalf("supervisor readiness = (%q, %v)", line, err)
		}
		return cmd
	}
	stopSupervisor := func(cmd *exec.Cmd) {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	}
	t0Pipe := func(t *testing.T) (*os.File, <-chan int64) {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = w.Close(); _ = r.Close() })
		return w, startLaunchT0Reader(r)
	}
	writeT0 := func(w *os.File, at int64) {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], uint64(at))
		if _, err := w.Write(b[:]); err != nil {
			t.Fatal(err)
		}
		_ = w.Close()
	}
	startForwarder := func(t *testing.T, cmd *exec.Cmd, t0Ch <-chan int64) (cancel chan struct{}, delays, resets chan time.Duration, fire chan time.Time, finished chan struct{}) {
		cancel = make(chan struct{})
		delays = make(chan time.Duration, 4)
		resets = make(chan time.Duration, 4)
		fire = make(chan time.Time, 1)
		finished = make(chan struct{})
		done := make(chan struct{})
		factory := func(d time.Duration) launchKillTimer {
			delays <- d
			return &fakeLaunchKillTimer{ch: fire, resets: resets}
		}
		go func() {
			defer close(finished)
			forwardLaunchSignals(cancel, cmd.Process, make(chan os.Signal, 1), t0Ch, done, factory, nil)
		}()
		t.Cleanup(func() {
			close(done)
			<-finished
		})
		return
	}
	waitAlive := func(t *testing.T, cmd *exec.Cmd) {
		t.Helper()
		body, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", cmd.Process.Pid))
		if err != nil {
			t.Fatalf("PID 1 was killed before the handback budget: %v", err)
		}
		fields := strings.Fields(string(body))
		if len(fields) > 2 && fields[2] == "Z" {
			t.Fatal("PID 1 was killed (zombie) before the handback budget")
		}
	}
	waitKilled := func(t *testing.T, cmd *exec.Cmd) {
		t.Helper()
		waited := make(chan error, 1)
		go func() { waited <- cmd.Wait() }()
		select {
		case err := <-waited:
			ws, _ := cmd.ProcessState.Sys().(syscall.WaitStatus)
			if err == nil || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
				t.Fatalf("supervisor wait = (%v, %v), want SIGKILL", err, ws)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("supervisor was not killed after the outer timer fired")
		}
	}
	innerEndpoint := time.Duration(handbackEscalationNs) + sessionGrace
	expectLong := func(t *testing.T, d time.Duration) {
		t.Helper()
		if d <= innerEndpoint {
			t.Fatalf("kill delay = %v, outer SIGKILL would coincide with or precede the inner cleanup grace endpoint %v", d, innerEndpoint)
		}
		if d < innerEndpoint+400*time.Millisecond || d > innerEndpoint+1500*time.Millisecond {
			t.Fatalf("kill delay = %v, want inner endpoint %v plus the settle margin %v", d, innerEndpoint, handbackCancelSettleMargin)
		}
	}
	t.Run("t0-before-cancel-uses-escalation-budget", func(t *testing.T) {
		cmd := startSupervisor(t)
		defer stopSupervisor(cmd)
		w, t0Ch := t0Pipe(t)
		writeT0(w, HandbackMonoNow())
		cancel, delays, resets, fire, _ := startForwarder(t, cmd, t0Ch)
		close(cancel)
		var first time.Duration
		select {
		case first = <-delays:
		case <-time.After(2 * time.Second):
			t.Fatal("no kill timer was armed after cancel")
		}
		if first < 20*time.Second {
			// t0 was consumed just after cancel: the timer must be extended.
			select {
			case d := <-resets:
				expectLong(t, d)
			case <-time.After(2 * time.Second):
				t.Fatal("t0 did not extend the timer")
			}
		} else {
			expectLong(t, first)
		}
		waitAlive(t, cmd)
		fire <- time.Now()
		waitKilled(t, cmd)
	})
	t.Run("cancel-then-t0-extends-the-timer", func(t *testing.T) {
		cmd := startSupervisor(t)
		defer stopSupervisor(cmd)
		w, t0Ch := t0Pipe(t)
		cancel, delays, resets, fire, _ := startForwarder(t, cmd, t0Ch)
		close(cancel)
		select {
		case d := <-delays:
			if d < base || d > base+time.Second {
				t.Fatalf("initial cancel delay = %v, want %v", d, base)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no kill timer was armed after cancel")
		}
		waitAlive(t, cmd)
		writeT0(w, HandbackMonoNow())
		select {
		case d := <-resets:
			expectLong(t, d)
		case <-time.After(2 * time.Second):
			t.Fatal("t0 did not extend the already armed kill timer")
		}
		waitAlive(t, cmd)
		fire <- time.Now()
		waitKilled(t, cmd)
	})
	t.Run("cancel-without-t0-keeps-ordinary-grace", func(t *testing.T) {
		cmd := startSupervisor(t)
		defer stopSupervisor(cmd)
		_, t0Ch := t0Pipe(t)
		cancel, delays, _, fire, _ := startForwarder(t, cmd, t0Ch)
		close(cancel)
		select {
		case d := <-delays:
			if d < base || d > base+time.Second {
				t.Fatalf("ordinary cancel delay = %v, want %v", d, base)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no kill timer was armed after cancel")
		}
		fire <- time.Now()
		waitKilled(t, cmd)
	})
	t.Run("both-ready-t0-wins-over-old-timer", func(t *testing.T) {
		cmd := startSupervisor(t)
		defer stopSupervisor(cmd)
		for i := 0; i < 16; i++ {
			cancel := make(chan struct{})
			delays := make(chan time.Duration, 4)
			resets := make(chan time.Duration, 4)
			fire := make(chan time.Time, 1)
			gate := make(chan struct{})
			release := make(chan struct{})
			t0Ch := make(chan int64, 1)
			done := make(chan struct{})
			finished := make(chan struct{})
			factory := func(d time.Duration) launchKillTimer {
				delays <- d
				return &fakeLaunchKillTimer{ch: fire, resets: resets, gate: gate, release: release}
			}
			go func() {
				defer close(finished)
				forwardLaunchSignals(cancel, cmd.Process, make(chan os.Signal, 1), t0Ch, done, factory, nil)
			}()
			close(cancel)
			select {
			case d := <-delays:
				if d < base || d > base+time.Second {
					t.Fatalf("iteration %d: initial cancel delay = %v, want %v", i, d, base)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("iteration %d: no kill timer was armed after cancel", i)
			}
			select {
			case <-gate:
			case <-time.After(2 * time.Second):
				t.Fatalf("iteration %d: timer channel was not armed", i)
			}
			// Both sources are ready before the watcher's next select.
			t0Ch <- HandbackMonoNow()
			fire <- time.Now()
			close(release)
			select {
			case d := <-resets:
				expectLong(t, d)
			case <-time.After(2 * time.Second):
				t.Fatalf("iteration %d: old cancel timer killed PID 1 instead of yielding to t0", i)
			}
			waitAlive(t, cmd)
			close(done)
			<-finished
		}
		waitAlive(t, cmd)
	})
}

type atomicClock struct{ ns atomic.Int64 }

func (c *atomicClock) now() int64              { return c.ns.Load() }
func (c *atomicClock) set(ns int64)            { c.ns.Store(ns) }
func (c *atomicClock) advance(d time.Duration) { c.ns.Add(int64(d)) }

// TestHandbackCleanup__DelayedEscalationSharesTheActualGraceEndpoint drives
// the production inner deadline schedule, the production supervisor receive
// loop and the outer cancel watcher from one controlled monotonic clock.
// Escalation processing takes one second past t0+28s, the inner cleanup grace
// then runs to its full endpoint, the outer fallback is fired while the last
// proxy exit report is still withheld, and releasing that report must reap the
// proxy before the supervisor writes and the client reads the timeout frame.
func TestHandbackCleanup__DelayedEscalationSharesTheActualGraceEndpoint(t *testing.T) {
	const t0 = int64(1000 * time.Second)
	clk := &atomicClock{}
	clk.set(t0)
	outer := exec.Command("/bin/sh", "-c", "trap '' TERM INT HUP; echo ready; while :; do sleep 1; done")
	outer.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := outer.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := outer.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = syscall.Kill(-outer.Process.Pid, syscall.SIGKILL)
		if outer.ProcessState == nil {
			_ = outer.Wait()
		}
	}()
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "ready" {
		t.Fatalf("outer supervisor readiness = (%q, %v)", line, err)
	}
	clockR, clockW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer clockR.Close()
	defer clockW.Close()
	t0Ch := startLaunchT0Reader(clockR)
	cancel := make(chan struct{})
	outerDone := make(chan struct{})
	outerFinished := make(chan struct{})
	outerDelays := make(chan time.Duration, 8)
	outerResets := make(chan time.Duration, 8)
	outerStops := make(chan struct{}, 4)
	outerFire := make(chan time.Time, 2)
	outerFactory := func(d time.Duration) launchKillTimer {
		outerDelays <- d
		return &fakeLaunchKillTimer{ch: outerFire, resets: outerResets, stops: outerStops}
	}
	go func() {
		defer close(outerFinished)
		forwardLaunchSignals(cancel, outer.Process, make(chan os.Signal, 1), t0Ch, outerDone, outerFactory, clk.now)
	}()
	var stopOnce sync.Once
	stopOuter := func() {
		stopOnce.Do(func() {
			close(outerDone)
			<-outerFinished
		})
	}
	t.Cleanup(stopOuter)

	proxy := exec.Command("/bin/sleep", "30")
	if err := proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if proxy.ProcessState == nil {
			_ = proxy.Process.Kill()
			_ = proxy.Wait()
		}
	}()
	c := newHandbackCoordinator(clk.now, -1)
	c.foregroundFn = func(int) bool { return true }
	id, peer := connectProxy(t, c, proxy.Process.Pid, func(int) bool { return true })
	sendProxy(t, c, proxy.Process.Pid, peer, id, frameTakeover)
	cleanupEnds := make(chan int64, 2)
	c.t0Notify = func(at int64) { _ = writeLaunchClockEvent(clockW, at) }
	c.cleanupNotify = func(end int64) {
		cleanupEnds <- end
		_ = writeLaunchClockEvent(clockW, end)
	}
	c.cleanupStartedNotify = func() {
		_ = writeLaunchClockEvent(clockW, launchClockCleanupStarted)
	}
	c.sendPidfd = func(fd int, sig unix.Signal, info *unix.Siginfo, flags int) error {
		clk.advance(time.Second)
		return unix.PidfdSendSignal(fd, sig, info, flags)
	}
	c.entryExit(23, t0)
	close(cancel)

	var outerDelay time.Duration
	select {
	case outerDelay = <-outerDelays:
	case <-time.After(2 * time.Second):
		t.Fatal("outer cancel watcher did not arm a timer")
	}
	if outerDelay < 20*time.Second {
		select {
		case outerDelay = <-outerResets:
		case <-time.After(2 * time.Second):
			t.Fatal("t0 did not extend the outer timer")
		}
	}
	wantInitial := 28*time.Second + sessionGrace + handbackCancelSettleMargin
	if outerDelay != wantInitial {
		t.Fatalf("outer initial delay = %v, want %v", outerDelay, wantInitial)
	}

	innerDelays := make(chan time.Duration, 4)
	innerResets := make(chan time.Duration, 4)
	innerFire := make(chan time.Time, 2)
	innerFactory := func(d time.Duration) launchKillTimer {
		innerDelays <- d
		return &fakeLaunchKillTimer{ch: innerFire, resets: innerResets}
	}
	var eventsMu sync.Mutex
	var events []string
	record := func(event string) {
		eventsMu.Lock()
		events = append(events, event)
		eventsMu.Unlock()
	}
	eventOrder := func() string {
		eventsMu.Lock()
		defer eventsMu.Unlock()
		return strings.Join(events, ",")
	}
	cleanupRan := make(chan struct{}, 1)
	tr := &tracer{
		entry: 200, code: 23, entryExited: true,
		hb: c, hbEvents: make(chan handbackEvent), server: &gatewayServer{},
		tasks:   map[int]*traceTask{proxy.Process.Pid: {pid: proxy.Process.Pid, group: proxy.Process.Pid}},
		permits: map[int]scriptPermit{}, decisions: map[int]execDecision{},
		reports: make(chan traceStop, 4), done: make(chan error, 1),
		signals: make(chan os.Signal, 1), waitDone: make(chan struct{}),
		newTimer: innerFactory,
		killRemaining: func() {
			record("final-cleanup")
			select {
			case cleanupRan <- struct{}{}:
			default:
			}
		},
	}
	tr.armEntryDeadline()
	select {
	case d := <-innerDelays:
		if d != 28*time.Second {
			t.Fatalf("inner escalation delay = %v, want 28s", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("inner escalation timer was not armed")
	}
	clk.set(t0 + int64(28*time.Second))
	if err := tr.handleDeadline(); err != nil {
		t.Fatal(err)
	}
	select {
	case d := <-innerResets:
		if d != sessionGrace {
			t.Fatalf("inner cleanup grace = %v, want %v", d, sessionGrace)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("inner cleanup timer was not reset after escalation")
	}
	var cleanupEnd int64
	select {
	case cleanupEnd = <-cleanupEnds:
	case <-time.After(2 * time.Second):
		t.Fatal("supervisor did not publish its cleanup endpoint")
	}
	wantCleanupEnd := t0 + int64(29*time.Second) + int64(sessionGrace)
	if cleanupEnd != wantCleanupEnd {
		t.Fatalf("cleanup endpoint = %d, want %d (delayed escalation + full grace)", cleanupEnd, wantCleanupEnd)
	}
	if !c.timeout {
		t.Fatal("escalating a taken-over unsettled proxy did not register the timeout")
	}
	var extended time.Duration
	select {
	case extended = <-outerResets:
	case <-time.After(2 * time.Second):
		t.Fatal("outer watcher did not extend to the actual cleanup endpoint")
	}
	wantExtended := time.Duration(cleanupEnd + int64(handbackCancelSettleMargin) - clk.now())
	if extended != wantExtended {
		t.Fatalf("extended outer delay = %v, want %v", extended, wantExtended)
	}
	alive := func(cmd *exec.Cmd) bool {
		body, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", cmd.Process.Pid))
		if err != nil {
			return false
		}
		fields := strings.Fields(string(body))
		return len(fields) > 2 && fields[2] != "Z"
	}
	if !alive(outer) {
		t.Fatal("outer watcher killed PID 1 before the inner cleanup endpoint")
	}

	releaseLast := make(chan struct{})
	loopDone := make(chan error, 1)
	go func() {
		for {
			s, err := tr.receive()
			if errors.Is(err, unix.ECHILD) {
				loopDone <- nil
				return
			}
			if err != nil {
				loopDone <- err
				return
			}
			if err := tr.sessionReport(s, false); err != nil {
				loopDone <- err
				return
			}
		}
	}()
	go func() {
		<-releaseLast
		err := proxy.Wait()
		var exitErr *exec.ExitError
		if err != nil && !errors.As(err, &exitErr) {
			loopDone <- fmt.Errorf("proxy wait: %w", err)
			return
		}
		ws, ok := proxy.ProcessState.Sys().(syscall.WaitStatus)
		if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
			loopDone <- fmt.Errorf("proxy wait status = %v, want SIGKILL", proxy.ProcessState)
			return
		}
		record("reaped")
		tr.reports <- traceStop{pid: proxy.Process.Pid, status: unix.WaitStatus(ws)}
		tr.done <- unix.ECHILD
		close(tr.waitDone)
	}()

	clk.set(cleanupEnd)
	innerFire <- time.Now()
	select {
	case <-cleanupRan:
	case <-time.After(2 * time.Second):
		t.Fatal("final cleanup did not run at the cleanup deadline")
	}
	stopped := false
	select {
	case <-outerStops:
		stopped = true
	case <-time.After(2 * time.Second):
	}
	outerFire <- time.Now()
	if !stopped {
		deadline := time.Now().Add(time.Second)
		for alive(outer) && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if !alive(outer) {
		t.Fatal("outer fallback killed PID 1 before the last exit event was reaped")
	}

	close(releaseLast)
	select {
	case err := <-loopDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("supervisor did not finish after the last exit report")
	}
	if got := eventOrder(); got != "final-cleanup,reaped" {
		t.Fatalf("cleanup/reap order = %q, want final-cleanup,reaped", got)
	}
	markerR, markerW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	code, launchErr := launchOutcome(&launchSpec{MarkerFD: int(markerW.Fd())}, &handbackRuntime{coord: c}, tr.hb.sessionStatus(tr.code), nil)
	_ = markerW.Close()
	if launchErr != nil || code != 125 {
		t.Fatalf("launchOutcome = (%d, %v), want (125, nil)", code, launchErr)
	}
	record("frame-written")
	var diag strings.Builder
	got, finalErr := (&Plan{}).finishLaunch(-1, 0, 0, markerR, &diag)
	_ = markerR.Close()
	if got != 125 || finalErr != nil {
		t.Fatalf("finishLaunch = (%d, %v), want (125, nil)", got, finalErr)
	}
	if diag.String() != HandbackTimeoutDiagnostic {
		t.Fatalf("diagnostic = %q, want one timeout line", diag.String())
	}
	record("frame-read")
	if got := eventOrder(); got != "final-cleanup,reaped,frame-written,frame-read" {
		t.Fatalf("cleanup/frame order = %q, want final-cleanup,reaped,frame-written,frame-read", got)
	}
	if !alive(outer) {
		t.Fatal("outer watcher killed PID 1 before the final frame was delivered")
	}
	stopOuter()
}
