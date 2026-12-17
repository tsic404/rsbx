//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"rsbx/internal/pty"
	"rsbx/internal/sandbox"
)

const (
	probeModeEnv            = "RSBX_TEST_HANDBACK"
	probeSinkEnv            = "RSBX_TEST_HANDBACK_SINK"
	probeCtlEnv             = "RSBX_TEST_HANDBACK_CTL"
	probeHandbackCtlModeEnv = "RSBX_TEST_HANDBACK_CTL_MODE"
)

// The window a byte is typed in, relative to the frozen handover order.
const (
	windowAfterMode    = "after-mode"
	windowAfterDiscard = "after-discard"
)

// TestHandbackProbe is a subprocess entry point: it owns a pty as its
// controlling terminal, so it is the proxy whose feedback the driver reads on
// the master side. Markers order every step, so no sleep stands in for a
// state. It runs the real handback and failure path and exits through the
// same status mapping as main.
func TestHandbackProbe(t *testing.T) {
	mode := os.Getenv(probeModeEnv)
	if mode == "" {
		return
	}
	report := func(format string, args ...any) {
		fmt.Fprintf(os.Stdout, format+"\n", args...)
	}
	var foreign *exec.Cmd
	cleanupForeign := func() {
		if foreign != nil {
			_ = foreign.Process.Kill()
			_, _ = foreign.Process.Wait()
			foreign = nil
		}
	}
	fail := func(format string, args ...any) {
		report("FAIL "+format, args...)
		cleanupForeign()
		os.Exit(1)
	}
	// The driver types the window interrupt and confirms the line discipline
	// took it; this read is only the harness release, not a judgement about
	// when the handover receives the signal.
	ctl := os.NewFile(3, "handback-control")
	pause := func() {
		var b [1]byte
		if _, err := ctl.Read(b[:]); err != nil {
			fail("window control read %v", err)
		}
	}
	entry, err := pty.Capture(os.Stdin)
	if err != nil {
		fail("capture %v", err)
	}
	// A non-default interrupt character proves the window follows the entry's
	// own table, not the pty default. Installing it makes the replay path see
	// ISIG already in force.
	entry.Lflag |= unix.ISIG | unix.ECHO | unix.ECHOCTL
	entry.Cc[unix.VINTR] = 0x18
	if err := pty.Apply(os.Stdin, entry); err != nil {
		fail("install entry mode %v", err)
	}
	terminal := &proxyTerminal{fd: os.Stdin, captured: entry, restore: entry, held: true}
	background := mode == "no-front"
	failureMode := mode == "lost" || mode == "lost-between" || mode == "before-mode-lost" ||
		mode == "discard-lost" || mode == "ioctl-error" || mode == "window-staged"
	script := "kill -STOP $$; exec cat > \"$" + probeSinkEnv + "\""
	if failureMode || background {
		script = "kill -STOP $$; exec sleep 30"
	}
	child := exec.Command("/bin/sh", "-c", script)
	child.Stdin = os.Stdin
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := child.Start(); err != nil {
		fail("child %v", err)
	}
	childDone := make(chan struct{})
	go func() {
		_ = child.Wait()
		close(childDone)
	}()
	group, err := unix.Getpgid(child.Process.Pid)
	if err != nil {
		fail("group %v", err)
	}
	terminal.entryGroup = group
	report("READY pid=%d group=%d", child.Process.Pid, group)
	queued := func() int {
		n, err := unix.IoctlGetInt(0, unix.TIOCINQ)
		if err != nil {
			return -1
		}
		return n
	}
	// waitQueued waits until more bytes than base are queued on the slave.
	// A count, not a poll, tells the driver's new line from bytes queued
	// before it: the same fd can otherwise look readable for an older line.
	waitQueued := func(base int) {
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			if queued() > base {
				return
			}
			if time.Now().After(deadline) {
				fail("no queued bytes after %d", base)
			}
		}
	}
	for deadline := time.Now().Add(5 * time.Second); !jobStopped(child.Process.Pid); {
		if time.Now().After(deadline) {
			fail("job never stopped")
		}
		time.Sleep(time.Millisecond)
	}
	// foreignFront gives the pty to a group outside this session, the way an
	// unrelated job takes the terminal while this proxy is handing it back.
	foreignFront := func() int {
		cleanupForeign()
		foreign = exec.Command("/bin/sleep", "30")
		foreign.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := foreign.Start(); err != nil {
			fail("foreign group %v", err)
		}
		foreignGroup, err := unix.Getpgid(foreign.Process.Pid)
		if err != nil {
			fail("foreign group %v", err)
		}
		if err := pty.SetForegroundGroup(0, foreignGroup); err != nil {
			fail("foreign handover %v", err)
		}
		return foreignGroup
	}
	if ctlMode := os.Getenv(probeHandbackCtlModeEnv); ctlMode != "" {
		fc := newTestHandbackControl(ctlMode)
		terminal.ctl = fc
		terminal.mono = fc.now
		fc.onCredential = func() {
			_, _, fc.credWindowRead = terminal.window.status()
		}
		hooks := handbackHooks{}
		if strings.HasPrefix(ctlMode, "failure") {
			// The front is taken between the ownership read and the mode
			// write, so the first checked step fails for real.
			hooks.beforeMode = func() { foreignFront() }
		}
		if ctlMode == "deadline-before-steps" {
			hooks.beforeMode = func() {
				fail("a terminal step ran after the t0+25s steps deadline")
			}
		}
		if ctlMode == "deadline-before-credential" {
			hooks.afterMove = func() {
				fc.nowNs = fc.t0 + int64(25*time.Second)
			}
		}
		if ctlMode == "deadline-crossing-mode" {
			hooks.afterMode = func() {
				fc.nowNs = fc.t0 + int64(25*time.Second)
			}
			hooks.beforeDiscard = func() {
				fail("the final discard started after the t0+25s deadline")
			}
		}
		if ctlMode == "deadline-crossing-discard" {
			hooks.afterDiscard = func() {
				fc.nowNs = fc.t0 + int64(25*time.Second)
			}
		}
		if ctlMode == "deadline-crossing-discard-wait" {
			go func() {
				var b [1]byte
				if _, err := ctl.Read(b[:]); err == nil {
					close(fc.done)
				}
			}()
			hooks.afterDiscard = func() {
				fc.nowNs = fc.t0 + int64(25*time.Second)
				report("CTL-WAITING")
			}
		}
		if ctlMode == "deadline-crossing-discard-error" {
			hooks.beforeDiscard = func() {
				fc.nowNs = fc.t0 + int64(25*time.Second)
				foreignFront()
			}
		}
		if ctlMode == "deadline-crossing-budget" {
			hooks.afterDiscard = func() { fc.stepNow = true }
		}
		err := terminal.handback(hooks)
		report("CTL-ERR=%t", err != nil)
		report("CTL-ENTRY-EXIT=%t CTL-ENTRY-STATUS=%d CTL-TAKEN=%t",
			terminal.entryExit, terminal.entryStatus, terminal.tookOver())
		names := make([]string, 0, len(fc.creds))
		for _, v := range fc.creds {
			names = append(names, fmt.Sprintf("%d", v))
		}
		report("CTL-CREDS=%s", strings.Join(names, ","))
		report("CTL-CRED-WINDOW-READS=%d", fc.credWindowRead)
		report("CTL-REPORTS=%d", len(fc.reports))
		for _, r := range fc.reports {
			report("CTL-REPORT result=%d budget_ms=%d", r.result, r.budget.Milliseconds())
		}
		report("CTL-DIAGS=%d", len(fc.diags))
		for _, d := range fc.diags {
			report("CTL-DIAG=%q", d)
		}
		front, _ := pty.GetForegroundGroup(os.Stdin)
		report("CTL-FRONT-ENTRY=%t", front == group)
		report("CTL-ADMITS=%d", fc.admits)
		report("CTL-ZERO-BUDGET-ADMITS=%d", fc.zeroBudgetAdmits)
		cleanupForeign()
		_ = child.Process.Kill()
		_, _ = child.Process.Wait()
		if err == nil {
			os.Exit(0)
		}
		os.Exit(failStatus(err, os.Stderr))
	}
	if background {
		// A job that never took the front: the entry owns the terminal from the
		// start, so the handover must leave its mode and queue alone and report
		// no failure.
		terminal.held = false
		// Sample the queue base before announcing readiness: the driver
		// writes its line only after this marker, so the base cannot absorb
		// that line and leave waitQueued(base) waiting forever.
		base := queued()
		report("NOFRONT-READY")
		waitQueued(base)
		kept := queued()
		report("QUEUE-BEFORE=%d", kept)
		report("LOST group=%d", foreignFront())
		if err := terminal.handback(handbackHooks{}); err != nil {
			fail("a job that never took the front failed the handover: %v", err)
		}
		seen, err := pty.Capture(os.Stdin)
		if err != nil {
			fail("capture kept %v", err)
		}
		report("HELD=false")
		report("MODE-KEPT=%t", pty.SameMode(seen, entry))
		report("QUEUE-KEPT=%t", queued() == kept)
		// A proxy that never held the front has no handover window to protect:
		// it never changed the terminal, so it installs no interrupt handler.
		cleanupForeign()
		_ = child.Process.Kill()
		_, _ = child.Process.Wait()
		os.Exit(0)
	}
	// Steps 1 and 2 boundaries used by the failure paths: the entry's mode is
	// installed and a line is typed into that window before the fault.
	windowHooks := func(fault func()) handbackHooks {
		hooks := handbackHooks{}
		hooks.afterMode = func() {
			seen, err := pty.Capture(os.Stdin)
			if err != nil {
				fail("capture restored %v", err)
			}
			base := queued()
			report("MODE-ENTRY=%t", pty.SameMode(seen, entry))
			report("MODE-READY")
			waitQueued(base)
			report("GAP-QUEUED")
			if fault != nil {
				fault()
			}
		}
		return hooks
	}
	if failureMode {
		if err := pty.Apply(os.Stdin, pty.Passthrough(entry)); err != nil {
			fail("install passthrough %v", err)
		}
		report("PASSTHROUGH")
		// The proxy's line is queued under its passthrough; whether it leaves
		// in the final discard is the outcome under test.
		waitQueued(0)
		report("LEFTOVER=%d", queued())
		var err error
		switch mode {
		case "lost":
			report("LOST group=%d", foreignFront())
			err = terminal.handback(handbackHooks{})
		case "lost-between":
			err = terminal.handback(windowHooks(func() {
				report("LOST group=%d", foreignFront())
			}))
		case "before-mode-lost":
			// The ownership read succeeded; the front is taken before the mode
			// ioctl, whose own kernel check must then refuse it.
			err = terminal.handback(handbackHooks{beforeMode: func() {
				report("LOST group=%d", foreignFront())
			}})
		case "ioctl-error":
			terminal.startWatch()
			err = handbackSteps(errorTerminal{proxyTerminal: terminal, discardErr: unix.EINTR},
				entry, group, windowHooks(nil))
		case "discard-lost":
			// The ownership read succeeds; the front is taken before the real
			// final discard, whose kernel check must refuse it after the tty
			// driver buffer flush that Linux performs first.
			hooks := windowHooks(nil)
			hooks.beforeDiscard = func() { report("LOST group=%d", foreignFront()) }
			err = terminal.handback(hooks)
		case "window-staged":
			// The window interrupt was staged before the fault; the failure
			// path must leave it unread.
			hooks := handbackHooks{}
			hooks.afterMode = func() {
				seen, err := pty.Capture(os.Stdin)
				if err != nil {
					fail("capture restored %v", err)
				}
				report("MODE-ENTRY=%t", pty.SameMode(seen, entry))
				report("MODE-READY")
				pause()
				for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
					if staged, _, _ := terminal.window.status(); staged > 0 {
						break
					}
					if time.Now().After(deadline) {
						fail("the window interrupt never reached the staging")
					}
				}
				report("LOST group=%d", foreignFront())
			}
			err = terminal.handback(hooks)
		}
		if !errors.Is(err, errTerminalHandbackFailed) {
			fail("handover should fail, got %v", err)
		}
		terminal.stopWatch()
		// A resumed job must not rewrite the terminal after the failed
		// handover: the watcher stops there, and the state the failing step
		// left must survive a SIGCONT and a sync attempt.
		if err := unix.Kill(unix.Getpgrp(), unix.SIGCONT); err != nil {
			fail("resume self %v", err)
		}
		time.Sleep(50 * time.Millisecond)
		terminal.syncForeground()
		seen, _ := pty.Capture(os.Stdin)
		report("failed=true")
		wantMode := entry
		if mode == "lost" || mode == "before-mode-lost" {
			wantMode = pty.Passthrough(entry)
		}
		report("MODE-KEPT=%t", pty.SameMode(seen, wantMode))
		report("QUEUE-KEPT=%t", queued() > 0)
		report("PROXY-FRONT=%t", pty.IsForeground(os.Stdin))
		// The supervisor terminates the entry once the real failure is
		// latched; this probe has no supervisor, so it models that step.
		_ = child.Process.Kill()
		report("ABORTED")
		if terminal.window != nil {
			staged, _, reads := terminal.window.status()
			report("WINDOW-STAGED=%d", staged)
			report("WINDOW-READS=%d", reads)
		}
		for deadline := time.Now().Add(2 * time.Second); jobAlive(child.Process.Pid); {
			if time.Now().After(deadline) {
				fail("entry survived the failed handover")
			}
			time.Sleep(time.Millisecond)
		}
		report("ENTRY-DEAD=true")
		cleanupForeign()
		os.Exit(failStatus(err, os.Stderr))
	}
	// The first key can be consumed locally before this proxy installed its
	// passthrough; the byte the line discipline consumed is replayed for the
	// remote's own mode.
	key, replayed := terminal.interrupt(syscall.SIGINT)
	if !replayed || len(key) != 1 || key[0] != entry.Cc[unix.VINTR] {
		fail("interrupt replay key=%v replay=%t", key, replayed)
	}
	report("REPLAYED=%#x", key[0])
	report("PASSTHROUGH")
	waitQueued(0)
	report("LEFTOVER=%d", queued())
	interruptWindow := ""
	switch mode {
	case "interrupt-before":
		interruptWindow = windowAfterMode
	case "interrupt-after":
		interruptWindow = windowAfterDiscard
	}
	hooks := handbackHooks{}
	hooks.afterMode = func() {
		seen, err := pty.Capture(os.Stdin)
		if err != nil {
			fail("capture restored %v", err)
		}
		base := queued()
		report("MODE-ENTRY=%t", pty.SameMode(seen, entry))
		report("MODE-READY")
		if interruptWindow == windowAfterMode {
			// The driver has typed the window interrupt and confirmed the
			// line discipline took it; release the steps.
			pause()
			return
		}
		waitQueued(base)
		report("GAP-QUEUED")
	}
	hooks.afterDiscard = func() {
		report("DISCARDED=%t", queued() == 0)
		base := queued()
		report("DISCARD-READY")
		if interruptWindow == windowAfterDiscard {
			pause()
			report("MOVED")
			return
		}
		waitQueued(base)
		report("WINDOW-QUEUED")
		report("MOVED")
	}
	if mode == "after-change" {
		hooks.afterMove = func() {
			report("AFTER-CHANGE group=%d", foreignFront())
		}
	}
	if err := terminal.handback(hooks); err != nil {
		fail("handover failed: %v", err)
	}
	// A window interrupt that arrives after the completed handover must not
	// terminate the proxy: the dedicated handler and reception path stay
	// installed until the proxy exits and drop the notification.
	if err := unix.Kill(os.Getpid(), unix.SIGINT); err != nil {
		fail("late window signal %v", err)
	}
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, dropped, _ := terminal.window.status(); dropped > 0 {
			break
		}
		if time.Now().After(deadline) {
			fail("the late window signal was not dropped")
		}
	}
	report("LATE-SIGINT-DROPPED=true")
	report("LATE-SIGINT-SURVIVED=true")
	after, _ := pty.Capture(os.Stdin)
	foreground, _ := pty.GetForegroundGroup(os.Stdin)
	report("HANDED entry=%t foreground=%d self=%d",
		pty.SameMode(after, entry), foreground, unix.Getpgrp())
	if mode == "entry-status" {
		// The entry program ended with the numeric status 42: after the
		// completed handover the proxy exits normally with that status and
		// leaves the window handler installed until the exit itself. The
		// delayed-window-SIGINT round is the separate success subtests.
		_ = exitGatewayStatus(42)
		fail("exitGatewayStatus returned for the numeric entry status")
	}
	if mode == "after-change" {
		// The front moved after the handover completed: the entry's business,
		// not a handback failure.
		report("AFTER-CHANGE-OK=true")
		cleanupForeign()
		os.Exit(0)
	}
	if err := unix.Kill(-group, unix.SIGCONT); err != nil {
		fail("resume %v", err)
	}
	report("RESUMED")
	select {
	case <-childDone:
	case <-time.After(5 * time.Second):
	}
	status, _ := child.ProcessState.Sys().(syscall.WaitStatus)
	report("CHILD-SIGNALLED=%t", status.Signaled())
	report("DONE")
	_ = exitGatewayStatus(0)
}

// errorTerminal reproduces one failed ioctl. The rest of the handover runs on
// the real terminal, so the test proves which step failed and that nothing
// after it touched the terminal.
type errorTerminal struct {
	proxyTerminal *proxyTerminal
	discardErr    error
}

func (e errorTerminal) OwnsForeground() bool { return e.proxyTerminal.OwnsForeground() }

func (e errorTerminal) RestoreEntryMode(mode *unix.Termios) error {
	return e.proxyTerminal.RestoreEntryMode(mode)
}

func (e errorTerminal) DiscardInput() error { return e.discardErr }

func (e errorTerminal) HandOver(group int) error { return e.proxyTerminal.HandOver(group) }

// handbackTerminalFake records the frozen handover order and lets a test fail
// one step or one ownership check without a terminal.
type handbackTerminalFake struct {
	steps       []string
	foreground  []bool // ownership answers, consumed in order; empty means true
	restoreErr  error
	discardErr  error
	handoverErr error
}

func (f *handbackTerminalFake) own() bool {
	if len(f.foreground) == 0 {
		return true
	}
	answer := f.foreground[0]
	f.foreground = f.foreground[1:]
	return answer
}

func (f *handbackTerminalFake) OwnsForeground() bool {
	f.steps = append(f.steps, "ownership")
	return f.own()
}

func (f *handbackTerminalFake) RestoreEntryMode(mode *unix.Termios) error {
	f.steps = append(f.steps, "mode")
	return f.restoreErr
}

func (f *handbackTerminalFake) DiscardInput() error {
	f.steps = append(f.steps, "discard")
	return f.discardErr
}

func (f *handbackTerminalFake) HandOver(group int) error {
	f.steps = append(f.steps, "move")
	return f.handoverErr
}

// TestHandbackSteps__StopsAtTheFirstFailure checks the frozen order and that a
// failed check or ioctl ends the sequence: no later step runs, so no later
// terminal ioctl can happen either.
func TestHandbackSteps__StopsAtTheFirstFailure(t *testing.T) {
	group := unix.Getpgrp() + 1
	cases := []struct {
		name      string
		terminal  *handbackTerminalFake
		wantErr   bool
		wantSteps string
	}{
		{"order", &handbackTerminalFake{}, false, "ownership mode ownership discard ownership move"},
		{"lost-before-mode", &handbackTerminalFake{foreground: []bool{false}}, true,
			"ownership"},
		{"lost-before-discard", &handbackTerminalFake{foreground: []bool{true, false}}, true,
			"ownership mode ownership"},
		{"lost-before-handover", &handbackTerminalFake{foreground: []bool{true, true, false}}, true,
			"ownership mode ownership discard ownership"},
		{"mode-failed", &handbackTerminalFake{restoreErr: unix.EINTR}, true,
			"ownership mode"},
		{"discard-failed", &handbackTerminalFake{discardErr: unix.EINTR}, true,
			"ownership mode ownership discard"},
		{"handover-failed", &handbackTerminalFake{handoverErr: unix.EIO}, true,
			"ownership mode ownership discard ownership move"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := handbackSteps(tc.terminal, &unix.Termios{}, group, handbackHooks{})
			if tc.wantErr {
				if !errors.Is(err, errTerminalHandbackFailed) {
					t.Fatalf("handover error = %v, want the failure status", err)
				}
			} else if err != nil {
				t.Fatalf("handover error = %v, want a completed handover", err)
			}
			if got := strings.Join(tc.terminal.steps, " "); got != tc.wantSteps {
				t.Fatalf("steps = %q, want %q", got, tc.wantSteps)
			}
		})
	}
}

// A front change after the completed handover is not a handover failure: the
// move is the last step and nothing re-reads ownership afterwards.
func TestHandbackSteps__FrontChangeAfterTheMoveIsNotAFailure(t *testing.T) {
	terminal := &handbackTerminalFake{}
	moved := false
	err := handbackSteps(terminal, &unix.Termios{}, unix.Getpgrp()+1, handbackHooks{
		afterMove: func() { moved = true },
	})
	if err != nil || !moved {
		t.Fatalf("handover = %v, afterMove = %t, want a completed handover", err, moved)
	}
	if got := strings.Join(terminal.steps, " "); got != "ownership mode ownership discard ownership move" {
		t.Fatalf("steps = %q", got)
	}
}

// TestFailStatus__ReportsTheFrozenHandoverFailure pins the observable failure
// result: status 125 and the exact standard-error line.
func TestFailStatus__HandoverFailureLeavesPresentationToTheClient(t *testing.T) {
	var stderr strings.Builder
	if status := failStatus(errTerminalHandbackFailed, &stderr); status != 125 {
		t.Fatalf("handover failure status = %d, want 125", status)
	}
	if got := stderr.String(); got != "" {
		t.Fatalf("the proxy wrote the diagnostic to caller stderr: %q (the client presents it once)", got)
	}
	stderr.Reset()
	if status := failStatus(errors.New("boom"), &stderr); status != 127 {
		t.Fatalf("other failure status = %d, want 127", status)
	}
	if got := stderr.String(); got != "rsbx-tramp: boom\n" {
		t.Fatalf("other failure stderr = %q", got)
	}
}

// TestHandback__LeavesAForeignOwnerAlone checks the two demoted paths: a proxy
// that never took the front leaves the owner's mode and queue alone, and one
// that took it and lost it fails without touching them.
func TestHandback__LeavesAForeignOwnerAlone(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a real pseudo-terminal is not a unit test")
	}
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	entry := &unix.Termios{
		Iflag: unix.ICRNL,
		Oflag: unix.OPOST | unix.ONLCR,
		Cflag: unix.CS8 | unix.CREAD,
		Lflag: unix.ISIG | unix.ICANON | unix.ECHO,
	}
	entry.Cc[unix.VINTR] = 0x03
	if err := pty.Apply(slave, pty.Passthrough(entry)); err != nil {
		t.Fatal(err)
	}
	if pty.IsForeground(slave) {
		t.Skip("this test process owns the pseudo terminal it just created")
	}
	never := &proxyTerminal{fd: slave, captured: entry, restore: entry, entryGroup: 1}
	if err := never.handback(handbackHooks{}); err != nil {
		t.Fatalf("a proxy that never took the front failed the handover: %v", err)
	}
	seen, err := pty.Capture(slave)
	if err != nil {
		t.Fatal(err)
	}
	if !pty.SameMode(seen, pty.Passthrough(entry)) {
		t.Fatalf("a proxy that never took the front changed the owner's mode: %+v", seen)
	}
	demoted := &proxyTerminal{fd: slave, captured: entry, restore: entry, entryGroup: 1, held: true}
	if err := demoted.handback(handbackHooks{}); !errors.Is(err, errTerminalHandbackFailed) {
		t.Fatalf("demoted proxy handover = %v, want the failure status", err)
	}
	seen, err = pty.Capture(slave)
	if err != nil {
		t.Fatal(err)
	}
	if !pty.SameMode(seen, pty.Passthrough(entry)) {
		t.Fatalf("demoted proxy changed the owner's mode: %+v", seen)
	}
}

// TestHandback__HandsTheFrontToTheEntry drives the probe as a real session
// leader, one subtest per window the frozen order defines.
func TestHandback__HandsTheFrontToTheEntry(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a real pseudo-terminal is not a unit test")
	}
	for _, tc := range []struct {
		name string
		mode string
		run  func(t *testing.T, d *handbackDriver)
	}{
		{"owned", "owned", func(t *testing.T, d *handbackDriver) {
			d.proxyLine(t)
			d.expectWindow(t)
			d.write(t, "echo GAP\r")
			d.next(t, "GAP-QUEUED")
			d.expectDiscard(t)
			d.write(t, "echo WINDOWX\x7f\r")
			d.next(t, "WINDOW-QUEUED")
			d.next(t, "MOVED")
			d.expectHanded(t)
			d.next(t, "RESUMED")
			d.write(t, "echo NEW-1\recho NEW-2\r")
			d.waitSink(t, "echo WINDOW\necho NEW-1\necho NEW-2\n")
			d.write(t, "\x18")
			d.next(t, "CHILD-SIGNALLED=true")
			d.expectExit(t, 0)
		}},
		{"interrupt-before-discard", "interrupt-before", func(t *testing.T, d *handbackDriver) {
			d.proxyLine(t)
			d.next(t, "MODE-ENTRY=true")
			d.next(t, "MODE-READY")
			d.interruptWindow(t)
			d.expectDiscard(t)
			d.write(t, "echo WINDOWX\x7f\r")
			d.next(t, "WINDOW-QUEUED")
			d.next(t, "MOVED")
			d.expectHanded(t)
			d.next(t, "RESUMED")
			d.write(t, "echo NEW-1\recho NEW-2\r")
			d.waitSink(t, "echo WINDOW\necho NEW-1\necho NEW-2\n")
			d.write(t, "\x18")
			d.next(t, "CHILD-SIGNALLED=true")
			d.expectExit(t, 0)
		}},
		{"interrupt-after-discard", "interrupt-after", func(t *testing.T, d *handbackDriver) {
			d.proxyLine(t)
			d.expectWindow(t)
			d.write(t, "echo GAP\r")
			d.next(t, "GAP-QUEUED")
			d.next(t, "DISCARDED=true")
			d.next(t, "DISCARD-READY")
			d.interruptWindow(t)
			d.next(t, "MOVED")
			d.expectHanded(t)
			d.next(t, "RESUMED")
			d.write(t, "echo NEW-1\recho NEW-2\r")
			d.waitSink(t, "echo NEW-1\necho NEW-2\n")
			d.write(t, "\x18")
			d.next(t, "CHILD-SIGNALLED=true")
			d.expectExit(t, 0)
		}},
		{"entry-status-propagation", "entry-status", func(t *testing.T, d *handbackDriver) {
			d.proxyLine(t)
			d.expectWindow(t)
			d.write(t, "echo GAP\r")
			d.next(t, "GAP-QUEUED")
			d.expectDiscard(t)
			d.write(t, "echo WINDOW\r")
			d.next(t, "WINDOW-QUEUED")
			d.next(t, "MOVED")
			d.expectHanded(t)
			d.expectExit(t, 42)
		}},
		{"front-change-after-the-move", "after-change", func(t *testing.T, d *handbackDriver) {
			d.proxyLine(t)
			d.expectWindow(t)
			d.write(t, "echo GAP\r")
			d.next(t, "GAP-QUEUED")
			d.expectDiscard(t)
			d.write(t, "echo WINDOW\r")
			d.next(t, "WINDOW-QUEUED")
			d.next(t, "MOVED")
			d.next(t, "AFTER-CHANGE ")
			d.next(t, "LATE-SIGINT-DROPPED=true")
			d.next(t, "AFTER-CHANGE-OK=true")
			d.expectExit(t, 0)
		}},
		{"lost-at-start", "lost", func(t *testing.T, d *handbackDriver) {
			d.proxyLine(t)
			d.next(t, "LOST group=")
			d.expectFailed(t, false, 0, true, true)
		}},
		{"lost-between-steps", "lost-between", func(t *testing.T, d *handbackDriver) {
			d.proxyLine(t)
			d.expectWindow(t)
			d.write(t, "echo GAP\r")
			d.next(t, "GAP-QUEUED")
			d.next(t, "LOST group=")
			d.expectFailed(t, false, 0, true, true)
		}},
		{"lost-before-the-mode-ioctl", "before-mode-lost", func(t *testing.T, d *handbackDriver) {
			d.proxyLine(t)
			d.next(t, "LOST group=")
			d.expectFailed(t, false, 0, true, true)
		}},
		{"lost-before-the-discard-ioctl", "discard-lost", func(t *testing.T, d *handbackDriver) {
			d.proxyLine(t)
			d.expectWindow(t)
			d.write(t, "echo GAP\r")
			d.next(t, "GAP-QUEUED")
			d.next(t, "LOST group=")
			d.expectFailed(t, false, 0, false, true)
		}},
		{"discard-error", "ioctl-error", func(t *testing.T, d *handbackDriver) {
			d.proxyLine(t)
			d.expectWindow(t)
			d.write(t, "echo GAP\r")
			d.next(t, "GAP-QUEUED")
			d.expectFailed(t, true, 0, false, true)
		}},
		{"window-staged-before-failure", "window-staged", func(t *testing.T, d *handbackDriver) {
			d.proxyLine(t)
			d.expectWindow(t)
			d.interruptWindow(t)
			d.next(t, "LOST group=")
			d.expectFailed(t, false, 1, true, false)
		}},
		{"background-never-held", "no-front", func(t *testing.T, d *handbackDriver) {
			d.next(t, "NOFRONT-READY")
			d.write(t, "echo KEPT\r")
			d.next(t, "QUEUE-BEFORE=")
			d.next(t, "LOST group=")
			d.next(t, "HELD=false")
			d.next(t, "MODE-KEPT=true")
			d.next(t, "QUEUE-KEPT=true")
			d.expectExit(t, 0)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newHandbackDriver(t, tc.mode)
			tc.run(t, d)
		})
	}
}

// handbackDriver runs the probe on a pty and orders every interaction by the
// probe's own markers.
type handbackDriver struct {
	t      *testing.T
	group  int
	master *os.File
	sink   string
	ctl    *os.File
	lines  chan string
	echo   chan struct{}
	exit   chan error
}

func newHandbackDriver(t *testing.T, mode string) *handbackDriver {
	t.Helper()
	return newHandbackDriverEnv(t, mode)
}

func newHandbackDriverEnv(t *testing.T, mode string, extraEnv ...string) *handbackDriver {
	t.Helper()
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		master.Close()
		slave.Close()
	})
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctlR, ctlW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	d := &handbackDriver{t: t, master: master, sink: t.TempDir() + "/entry-input",
		ctl: ctlW, lines: make(chan string, 64), echo: make(chan struct{}, 1),
		exit: make(chan error, 1)}
	cmd := exec.Command(exe, "-test.run=TestHandbackProbe")
	cmd.Env = append(os.Environ(), probeModeEnv+"="+mode, probeSinkEnv+"="+d.sink, probeCtlEnv+"=3")
	cmd.Env = append(cmd.Env, extraEnv...)
	cmd.ExtraFiles = []*os.File{ctlR}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ctlR.Close()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		_ = ctlW.Close()
	})
	go func() {
		defer close(d.lines)
		var pending string
		buf := make([]byte, 4096)
		for {
			n, err := master.Read(buf)
			if n > 0 {
				pending += string(buf[:n])
				// The line discipline echoes a signal character as "^X"
				// without a newline; lift it out of the line stream so the
				// subsequent markers stay line-aligned.
				if i := strings.Index(pending, "^X"); i >= 0 {
					pending = pending[:i] + pending[i+2:]
					select {
					case d.echo <- struct{}{}:
					default:
					}
				}
				for {
					j := strings.IndexByte(pending, '\n')
					if j < 0 {
						break
					}
					line := strings.TrimRight(pending[:j], "\r")
					pending = pending[j+1:]
					for _, part := range strings.Split(line, "\r") {
						if strings.TrimSpace(part) != "" {
							d.lines <- part
						}
					}
				}
			}
			if err != nil {
				return
			}
		}
	}()
	go func() { d.exit <- cmd.Wait() }()
	ready := d.next(t, "READY ")
	if _, err := fmt.Sscanf(ready[strings.Index(ready, "group="):], "group=%d", &d.group); err != nil {
		t.Fatalf("probe did not report its entry group: %q", ready)
	}
	return d
}

// next waits for a line containing want and fails on a probe failure line.
func (d *handbackDriver) next(t *testing.T, want string) string {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case line, ok := <-d.lines:
			if !ok {
				t.Fatalf("probe closed before %q", want)
			}
			if strings.Contains(line, "FAIL") {
				t.Fatalf("probe failed: %q", line)
			}
			if strings.Contains(line, want) {
				return line
			}
		case <-deadline:
			t.Fatalf("probe never reported %q", want)
		}
	}
}

func (d *handbackDriver) write(t *testing.T, body string) {
	t.Helper()
	if _, err := d.master.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
}
func (d *handbackDriver) release(t *testing.T) {
	t.Helper()
	if _, err := d.ctl.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
}

// interruptWindow types the entry's interrupt character while the proxy still
// owns the front. The line discipline's echo of the control character is the
// kernel-side confirmation that it processed the key and generated the signal
// for the proxy's group; only then is the probe released.
func (d *handbackDriver) interruptWindow(t *testing.T) {
	t.Helper()
	d.write(t, "\x18")
	select {
	case <-d.echo:
	case <-time.After(10 * time.Second):
		t.Fatal("line discipline never echoed the window interrupt")
	}
	d.release(t)
}

// proxyLine waits until the proxy is in passthrough and types the line it
// owns there.
func (d *handbackDriver) proxyLine(t *testing.T) {
	t.Helper()
	d.next(t, "PASSTHROUGH")
	d.write(t, "echo PROXY\r")
}
func (d *handbackDriver) expectWindow(t *testing.T) {
	t.Helper()
	d.next(t, "MODE-ENTRY=true")
	d.next(t, "MODE-READY")
}

func (d *handbackDriver) expectDiscard(t *testing.T) {
	t.Helper()
	d.next(t, "DISCARDED=true")
	d.next(t, "DISCARD-READY")
}

func (d *handbackDriver) expectHanded(t *testing.T) {
	t.Helper()
	d.next(t, "LATE-SIGINT-DROPPED=true")
	d.next(t, "LATE-SIGINT-SURVIVED=true")
	line := d.next(t, "HANDED ")
	if !strings.Contains(line, "entry=true") {
		t.Fatalf("handback did not restore the entry's mode: %q", line)
	}
	if !strings.Contains(line, fmt.Sprintf("foreground=%d", d.group)) {
		t.Fatalf("the entry's group did not get the front: %q", line)
	}
}

func (d *handbackDriver) expectFailed(t *testing.T, wantProxyFront bool, wantStaged int, hasWindow, wantQueue bool) {
	t.Helper()
	d.next(t, "failed=true")
	d.next(t, "MODE-KEPT=true")
	d.next(t, fmt.Sprintf("QUEUE-KEPT=%t", wantQueue))
	d.next(t, fmt.Sprintf("PROXY-FRONT=%t", wantProxyFront))
	d.next(t, "ABORTED")
	if hasWindow {
		d.next(t, fmt.Sprintf("WINDOW-STAGED=%d", wantStaged))
		d.next(t, "WINDOW-READS=0")
	}
	d.next(t, "ENTRY-DEAD=true")
	d.expectExit(t, 125)
}

func (d *handbackDriver) waitSink(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		body, err := os.ReadFile(d.sink)
		if err == nil && string(body) == want {
			return
		}
		if err == nil && len(body) > len(want) {
			t.Fatalf("entry read %q, want %q", body, want)
		}
		if time.Now().After(deadline) {
			t.Fatalf("entry never read %q: %q (%v)", want, body, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (d *handbackDriver) expectExit(t *testing.T, want int) {
	t.Helper()
	select {
	case err := <-d.exit:
		var exitErr *exec.ExitError
		code := 0
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else if err != nil {
			t.Fatalf("probe exit: %v", err)
		}
		if code != want {
			t.Fatalf("probe exit = %d, want %d", code, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("probe did not exit")
	}
}

// jobStopped reports whether pid is stopped, which is the state a shell leaves
// a job in before it hands the terminal over.
func jobStopped(pid int) bool {
	body, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	fields := strings.Fields(string(body))
	return len(fields) > 2 && fields[2] == "T"
}

func jobAlive(pid int) bool {
	body, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	fields := strings.Fields(string(body))
	return len(fields) > 2 && fields[2] != "Z"
}

// TestProxyTerminalOperations__RunOnARealPty exercises the production terminal
// value behind the handback order without needing a foreground owner: a pty
// this process does not own refuses ownership, and the operations still run
// and report their result.
func TestProxyTerminalOperations__RunOnARealPty(t *testing.T) {
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	terminal := &proxyTerminal{fd: slave, captured: &unix.Termios{}, held: true}
	if terminal.OwnsForeground() {
		t.Fatal("a pty opened by this test reports this process as its owner")
	}
	if err := terminal.RestoreEntryMode(nil); err != nil {
		t.Fatalf("nil entry mode = %v", err)
	}
	_ = terminal.DiscardInput()
	_ = terminal.HandOver(unix.Getpgrp())
	if err := terminal.handback(handbackHooks{}); !errors.Is(err, errTerminalHandbackFailed) {
		t.Fatalf("handover on an unowned pty = %v, want the failure status", err)
	}
	// The supervisor terminates the entry on a latched failure (M-3); the
	// proxy itself performs no terminal action after the failure.
}

// sideEffectTerminal models Linux's failed final discard: the ioctl clears
// the tty driver buffer before the line-discipline foreground check refuses
// it. The readable queue is what the check protects, so it survives.
type sideEffectTerminal struct {
	*handbackTerminalFake
	readable     []byte
	driverBuffer []byte
	discards     int
	moved        bool
}

func (s *sideEffectTerminal) DiscardInput() error {
	s.steps = append(s.steps, "discard")
	s.discards++
	s.driverBuffer = nil
	return unix.EINTR
}

func (s *sideEffectTerminal) HandOver(group int) error {
	s.moved = true
	return nil
}

// TestHandbackSteps__DiscardSideEffectIsNotRolledBack pins the allowed
// exception: a failed discard may already have cleared the driver buffer, and
// the handover neither retries it, replays the input, rolls back the readable
// queue, nor moves the front.
func TestHandbackSteps__DiscardSideEffectIsNotRolledBack(t *testing.T) {
	terminal := &sideEffectTerminal{
		handbackTerminalFake: &handbackTerminalFake{},
		readable:             []byte("leftover line\n"),
		driverBuffer:         []byte("pending bytes"),
	}
	err := handbackSteps(terminal, &unix.Termios{}, unix.Getpgrp()+1, handbackHooks{})
	if !errors.Is(err, errTerminalHandbackFailed) {
		t.Fatalf("handover error = %v, want the failure status", err)
	}
	if got := strings.Join(terminal.steps, " "); got != "ownership mode ownership discard" {
		t.Fatalf("steps = %q, want the sequence to stop at the discard", got)
	}
	if terminal.discards != 1 {
		t.Fatalf("discard ran %d times, want no retry", terminal.discards)
	}
	if len(terminal.driverBuffer) != 0 {
		t.Fatalf("the kernel's own clear was rolled back: %q", terminal.driverBuffer)
	}
	if string(terminal.readable) != "leftover line\n" {
		t.Fatalf("the readable queue was changed: %q", terminal.readable)
	}
	if terminal.moved {
		t.Fatal("a failed discard still moved the front")
	}
}

// The window interrupt is retained in user space until the handover decides.
// A failed handover must leave that handler installed: reverting SIGINT to
// the default action would let a late window interrupt replace the frozen 125
// status with a signal death.
const windowFailureEnv = "RSBX_TEST_WINDOW_FAILURE"

// TestWindowFailureProbe is a subprocess entry point: it fails a handover on
// an unowned pty and then signals itself. Without the reception path still
// installed the default action ends the process; with it the signal waits in
// the unread channel and the probe reaches its exit status.
func TestWindowFailureProbe(t *testing.T) {
	if os.Getenv(windowFailureEnv) != "1" {
		return
	}
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	entry := &unix.Termios{
		Iflag: unix.ICRNL,
		Oflag: unix.OPOST | unix.ONLCR,
		Cflag: unix.CS8 | unix.CREAD,
		Lflag: unix.ISIG | unix.ICANON | unix.ECHO,
	}
	terminal := &proxyTerminal{fd: slave, captured: entry, restore: entry, held: true, entryGroup: 1}
	if err := terminal.handback(handbackHooks{}); !errors.Is(err, errTerminalHandbackFailed) {
		t.Fatalf("handover on an unowned pty = %v, want the failure status", err)
	}
	fmt.Println("FAILED-HANDOVER")
	if err := unix.Kill(os.Getpid(), unix.SIGINT); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	fmt.Println("SURVIVED")
	os.Exit(3)
}

func TestHandback__FailureKeepsTheWindowHandler(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestWindowFailureProbe$")
	cmd.Env = append(os.Environ(), windowFailureEnv+"=1")
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() && status.Signal() == syscall.SIGINT {
			t.Fatalf("a failed handover reverted the window handler: %v\n%s", err, out)
		}
	} else if err != nil {
		t.Fatalf("probe failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "FAILED-HANDOVER") || !strings.Contains(string(out), "SURVIVED") {
		t.Fatalf("probe output = %q", out)
	}
	if code := cmd.ProcessState.ExitCode(); code != 3 {
		t.Fatalf("probe exit = %d, want 3 (it ran past the late interrupt), output %q", code, out)
	}
}

// TestWindowSignals__SuccessStopsForwardingAndDropsLate covers the completed
// handover's staging: a notification received before the confirmation is
// drained, and a real SIGINT arriving afterwards is dropped by the reception
// layer while the dedicated handler stays installed.
func TestWindowSignals__SuccessStopsForwardingAndDropsLate(t *testing.T) {
	w := newWindowSignals()
	if err := unix.Kill(os.Getpid(), unix.SIGINT); err != nil {
		t.Fatal(err)
	}
	waitStaged(t, w)
	w.stopForwarding()
	if n := w.drain(); n != 1 {
		t.Fatalf("drained %d staged notifications, want 1", n)
	}
	if err := unix.Kill(os.Getpid(), unix.SIGINT); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if len(w.staging) != 0 {
		t.Fatal("a late window interrupt was staged after the confirmation")
	}
}

// TestWindowSignals__ForwardAfterTheConfirmationIsDropped checks the gate the
// mutex serializes: the notification staged before the confirmation is
// drained, and a forward after it writes nothing even on an empty staging.
func TestWindowSignals__ForwardAfterTheConfirmationIsDropped(t *testing.T) {
	w := &windowSignals{notify: make(chan os.Signal, 1), staging: make(chan struct{}, 1)}
	w.forward()
	if len(w.staging) != 1 {
		t.Fatal("a notification before the confirmation was not staged")
	}
	w.stopForwarding()
	if n := w.drain(); n != 1 {
		t.Fatalf("drained %d, want 1", n)
	}
	if len(w.staging) != 0 {
		t.Fatal("the staging was not emptied")
	}
	// The staging is empty now: a forward that ignored the confirmation would
	// land in it, so the write, not the channel's capacity, decides this case.
	w.forward()
	if len(w.staging) != 0 {
		t.Fatal("a forward after the confirmation wrote to an empty staging")
	}
	if _, dropped, _ := w.status(); dropped != 1 {
		t.Fatalf("dropped = %d, want the post-confirmation forward counted as dropped", dropped)
	}
}

// TestWindowSignals__StatusCountsTheStagingAndTheDropped is the failure-path
// gate's observable: a notification that reached the staging is still there
// and no read was attempted, while a late one the reception layer discarded
// after the stop is counted as dropped.
func TestWindowSignals__StatusCountsTheStagingAndTheDropped(t *testing.T) {
	w := newWindowSignals()
	if err := unix.Kill(os.Getpid(), unix.SIGINT); err != nil {
		t.Fatal(err)
	}
	waitStaged(t, w)
	if staged, dropped, reads := w.status(); staged != 1 || dropped != 0 || reads != 0 {
		t.Fatalf("status = (%d, %d, %d), want (1, 0, 0) before the stop", staged, dropped, reads)
	}
	w.stopForwarding()
	if err := unix.Kill(os.Getpid(), unix.SIGINT); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, dropped, _ := w.status(); dropped == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the late window interrupt was not dropped after the stop")
		}
	}
	if staged, dropped, reads := w.status(); staged != 1 || dropped != 1 || reads != 0 {
		t.Fatalf("status = (%d, %d, %d), want (1, 1, 0) before the drain", staged, dropped, reads)
	}
	if n := w.drain(); n != 1 {
		t.Fatalf("drained %d staged notifications, want 1", n)
	}
	if staged, dropped, reads := w.status(); staged != 0 || dropped != 1 || reads != 1 {
		t.Fatalf("status = (%d, %d, %d), want (0, 1, 1) after the drain", staged, dropped, reads)
	}
}

func waitStaged(t *testing.T, w *windowSignals) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if len(w.staging) > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the window interrupt was not staged")
		}
	}
}

// testHandbackControl is the proxy-side control channel double for the probe
// decision modes. It records every credential, result report and diagnostic
// the production handback path writes.
type recordedReport struct {
	result sandbox.HandbackResult
	budget time.Duration
}

type testHandbackControl struct {
	nowNs            int64
	hasT0            bool
	t0               int64
	entryExited      bool
	entryStatus      int
	admitGranted     bool
	admitStatus      int
	admitErr         error
	takeoverErr      error
	creds            []sandbox.HandbackCredential
	reports          []recordedReport
	diags            []string
	diagBudgets      []time.Duration
	takeovers        int
	admits           int
	zeroBudgetAdmits int
	stepNow          bool
	stepCalls        int
	done             chan struct{}
	exitCh           chan struct{}
	onCredential     func()
	credWindowRead   int
}

func newTestHandbackControl(mode string) *testHandbackControl {
	fc := &testHandbackControl{nowNs: int64(1000 * time.Second)}
	switch mode {
	case "grant":
		fc.admitGranted = true
	case "entry-exited":
		fc.entryExited = true
		fc.entryStatus = 23
		fc.admitStatus = 23
	case "failure-at16":
		fc.hasT0 = true
		fc.t0 = int64(1000 * time.Second)
		fc.nowNs = fc.t0 + int64(16*time.Second)
	case "failure-past16":
		fc.hasT0 = true
		fc.t0 = int64(1000 * time.Second)
		fc.nowNs = fc.t0 + int64(16*time.Second) + 1
	case "deadline-before-steps":
		fc.hasT0 = true
		fc.t0 = int64(1000 * time.Second)
		fc.nowNs = fc.t0 + int64(25*time.Second)
		fc.done = make(chan struct{})
		close(fc.done)
	case "deadline-before-credential":
		fc.hasT0 = true
		fc.t0 = int64(1000 * time.Second)
		fc.nowNs = fc.t0
		fc.admitGranted = true
		fc.done = make(chan struct{})
		close(fc.done)
	case "deadline-crossing-mode":
		fc.hasT0 = true
		fc.t0 = int64(1000 * time.Second)
		fc.nowNs = fc.t0
		fc.admitGranted = true
		fc.done = make(chan struct{})
		close(fc.done)
	case "admit-error":
		fc.admitErr = errors.New("handover admission timed out")
	case "deadline-crossing-discard":
		fc.hasT0 = true
		fc.t0 = int64(1000 * time.Second)
		fc.nowNs = fc.t0
		fc.admitGranted = true
		fc.done = make(chan struct{})
		close(fc.done)
	case "deadline-crossing-discard-wait":
		fc.hasT0 = true
		fc.t0 = int64(1000 * time.Second)
		fc.nowNs = fc.t0
		fc.admitGranted = true
		fc.done = make(chan struct{})
	case "deadline-crossing-discard-error":
		fc.hasT0 = true
		fc.t0 = int64(1000 * time.Second)
		fc.nowNs = fc.t0
		fc.admitGranted = true
		fc.done = make(chan struct{})
		close(fc.done)
	case "deadline-crossing-budget":
		fc.hasT0 = true
		fc.t0 = int64(1000 * time.Second)
		fc.nowNs = fc.t0
		fc.done = make(chan struct{})
		close(fc.done)
	}
	return fc
}

func (f *testHandbackControl) now() int64 {
	if f.stepNow {
		f.stepCalls++
		if f.stepCalls == 1 {
			return f.t0 + int64(24*time.Second)
		}
		return f.t0 + int64(25*time.Second)
	}
	return f.nowNs
}
func (f *testHandbackControl) Takeover(time.Duration) error {
	f.takeovers++
	return f.takeoverErr
}
func (f *testHandbackControl) Credential(v sandbox.HandbackCredential, budget time.Duration) error {
	if f.onCredential != nil {
		f.onCredential()
	}
	f.creds = append(f.creds, v)
	return nil
}
func (f *testHandbackControl) Report(result sandbox.HandbackResult, budget time.Duration) error {
	f.reports = append(f.reports, recordedReport{result: result, budget: budget})
	return nil
}
func (f *testHandbackControl) Admit(budget time.Duration) (bool, int, error) {
	f.admits++
	if budget <= 0 {
		f.zeroBudgetAdmits++
		return false, 0, fmt.Errorf("handback control write budget exhausted")
	}
	if f.admitErr != nil {
		return false, 0, f.admitErr
	}
	return f.admitGranted, f.admitStatus, nil
}
func (f *testHandbackControl) Diagnostic(text string, budget time.Duration) error {
	f.diags = append(f.diags, text)
	f.diagBudgets = append(f.diagBudgets, budget)
	return nil
}
func (f *testHandbackControl) EntryExited() (bool, int)     { return f.entryExited, f.entryStatus }
func (f *testHandbackControl) EntryExitTime() (bool, int64) { return f.hasT0, f.t0 }
func (f *testHandbackControl) EntryExitSignal() <-chan struct{} {
	if f.exitCh != nil {
		return f.exitCh
	}
	return nil
}
func (f *testHandbackControl) Done() <-chan struct{} {
	if f.done != nil {
		return f.done
	}
	return nil
}

// TestHandbackControl__ProbeDecisions drives the production proxy handback
// against a real PTY with the control channel double: the admitted handover
// writes 已交回, the entry-exited denial writes 入口已退出 without moving the
// front, and a real failure writes no credential, reports failed within the
// monotonic budget and sends the reserved diagnostic once.
func TestHandbackControl__ProbeDecisions(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ctlMode string
		check   func(t *testing.T, d *handbackDriver)
	}{
		{"granted-handback-writes-handed-back", "grant", func(t *testing.T, d *handbackDriver) {
			d.next(t, "CTL-ERR=false")
			if line := d.next(t, "CTL-ENTRY-EXIT="); !strings.Contains(line, "CTL-ENTRY-EXIT=false") {
				t.Fatalf("entry-exit flag: %q", line)
			}
			if line := d.next(t, "CTL-CREDS="); line != "CTL-CREDS=1" {
				t.Fatalf("credential = %q, want 1 (handed-back)", line)
			}
			if line := d.next(t, "CTL-CRED-WINDOW-READS="); line != "CTL-CRED-WINDOW-READS=1" {
				t.Fatalf("credential was written outside the closed notification path: %q", line)
			}
			d.next(t, "CTL-REPORTS=1")
			d.next(t, "CTL-REPORT result=1 budget_ms=")
			d.next(t, "CTL-DIAGS=0")
			d.next(t, "CTL-FRONT-ENTRY=true")
			d.expectExit(t, 0)
		}},
		{"entry-exited-skips-the-transfer", "entry-exited", func(t *testing.T, d *handbackDriver) {
			d.next(t, "CTL-ERR=false")
			line := d.next(t, "CTL-ENTRY-EXIT=true")
			if !strings.Contains(line, "CTL-ENTRY-STATUS=23") {
				t.Fatalf("entry status line = %q, want 23", line)
			}
			if line := d.next(t, "CTL-CREDS="); line != "CTL-CREDS=2" {
				t.Fatalf("credential = %q, want 2 (entry-exited)", line)
			}
			if line := d.next(t, "CTL-CRED-WINDOW-READS="); line != "CTL-CRED-WINDOW-READS=1" {
				t.Fatalf("credential was written outside the closed notification path: %q", line)
			}
			d.next(t, "CTL-REPORT result=1")
			d.next(t, "CTL-DIAGS=0")
			d.next(t, "CTL-FRONT-ENTRY=false")
			d.expectExit(t, 0)
		}},
		{"failure-full-report-budget-and-diagnostic", "failure", func(t *testing.T, d *handbackDriver) {
			d.next(t, "CTL-ERR=true")
			d.next(t, "CTL-ENTRY-EXIT=false")
			if line := d.next(t, "CTL-CREDS="); line != "CTL-CREDS=" {
				t.Fatalf("a failure wrote a credential: %q", line)
			}
			d.next(t, "CTL-REPORTS=1")
			d.next(t, "CTL-REPORT result=2 budget_ms=10000")
			d.next(t, "CTL-DIAGS=1")
			d.next(t, `CTL-DIAG="terminal handback failed\n"`)
			d.expectExit(t, 125)
		}},
		{"failure-at-16s-reports-with-9s", "failure-at16", func(t *testing.T, d *handbackDriver) {
			d.next(t, "CTL-ERR=true")
			d.next(t, "CTL-REPORTS=1")
			d.next(t, "CTL-REPORT result=2 budget_ms=9000")
			d.next(t, "CTL-DIAGS=1")
			d.expectExit(t, 125)
		}},
		{"failure-past-16s-skips-report", "failure-past16", func(t *testing.T, d *handbackDriver) {
			d.next(t, "CTL-ERR=true")
			d.next(t, "CTL-REPORTS=0")
			d.next(t, "CTL-DIAGS=1")
			d.next(t, `CTL-DIAG="terminal handback failed\n"`)
			d.expectExit(t, 125)
		}},
		{"admit-channel-error-does-not-fabricate-failure", "admit-error", func(t *testing.T, d *handbackDriver) {
			d.next(t, "CTL-ERR=true")
			d.next(t, "CTL-ENTRY-EXIT=false")
			if line := d.next(t, "CTL-CREDS="); line != "CTL-CREDS=" {
				t.Fatalf("a control error wrote a credential: %q", line)
			}
			d.next(t, "CTL-REPORTS=0")
			d.next(t, "CTL-DIAGS=0")
			d.next(t, "CTL-FRONT-ENTRY=false")
			d.expectExit(t, 127)
		}},
		{"deadline-before-steps-skips-steps-and-credential", "deadline-before-steps", func(t *testing.T, d *handbackDriver) {
			d.next(t, "CTL-ERR=true")
			d.next(t, "CTL-ENTRY-EXIT=false")
			if line := d.next(t, "CTL-CREDS="); line != "CTL-CREDS=" {
				t.Fatalf("a past-deadline handover wrote a credential: %q", line)
			}
			d.next(t, "CTL-REPORTS=0")
			d.next(t, "CTL-DIAGS=0")
			d.next(t, "CTL-FRONT-ENTRY=false")
			d.expectExit(t, 127)
		}},
		{"deadline-before-credential-writes-no-credential", "deadline-before-credential", func(t *testing.T, d *handbackDriver) {
			d.next(t, "CTL-ERR=true")
			d.next(t, "CTL-ENTRY-EXIT=false")
			if line := d.next(t, "CTL-CREDS="); line != "CTL-CREDS=" {
				t.Fatalf("a past-deadline handover wrote a credential: %q", line)
			}
			d.next(t, "CTL-REPORTS=0")
			d.next(t, "CTL-DIAGS=0")
			d.next(t, "CTL-FRONT-ENTRY=true")
			d.expectExit(t, 127)
		}},
		{"mode-restore-crosses-deadline-skips-discard", "deadline-crossing-mode", func(t *testing.T, d *handbackDriver) {
			d.next(t, "CTL-ERR=true")
			d.next(t, "CTL-ENTRY-EXIT=false")
			if line := d.next(t, "CTL-CREDS="); line != "CTL-CREDS=" {
				t.Fatalf("a past-deadline handover wrote a credential: %q", line)
			}
			d.next(t, "CTL-REPORTS=0")
			d.next(t, "CTL-DIAGS=0")
			d.next(t, "CTL-FRONT-ENTRY=false")
			d.expectExit(t, 127)
		}},
		{"discard-crosses-deadline-skips-admission", "deadline-crossing-discard", func(t *testing.T, d *handbackDriver) {
			d.next(t, "CTL-ERR=true")
			d.next(t, "CTL-ENTRY-EXIT=false")
			if line := d.next(t, "CTL-CREDS="); line != "CTL-CREDS=" {
				t.Fatalf("a post-deadline discard wrote a credential: %q", line)
			}
			d.next(t, "CTL-REPORTS=0")
			d.next(t, "CTL-DIAGS=0")
			if line := d.next(t, "CTL-FRONT-ENTRY="); !strings.Contains(line, "=false") {
				t.Fatalf("a post-deadline discard moved the front: %q", line)
			}
			if line := d.next(t, "CTL-ADMITS="); line != "CTL-ADMITS=0" {
				t.Fatalf("a post-deadline discard requested admission: %q", line)
			}
			d.expectExit(t, 127)
		}},
		{"discard-crosses-deadline-waits-for-supervisor", "deadline-crossing-discard-wait", func(t *testing.T, d *handbackDriver) {
			d.next(t, "CTL-WAITING")
			select {
			case err := <-d.exit:
				t.Fatalf("probe exited before the supervisor settled: %v", err)
			case <-time.After(200 * time.Millisecond):
			}
			d.release(t)
			d.next(t, "CTL-ERR=true")
			d.next(t, "CTL-ENTRY-EXIT=false")
			if line := d.next(t, "CTL-CREDS="); line != "CTL-CREDS=" {
				t.Fatalf("a post-deadline discard wrote a credential: %q", line)
			}
			d.next(t, "CTL-REPORTS=0")
			d.next(t, "CTL-DIAGS=0")
			if line := d.next(t, "CTL-FRONT-ENTRY="); !strings.Contains(line, "=false") {
				t.Fatalf("a post-deadline discard moved the front: %q", line)
			}
			if line := d.next(t, "CTL-ADMITS="); line != "CTL-ADMITS=0" {
				t.Fatalf("a post-deadline discard requested admission: %q", line)
			}
			d.expectExit(t, 127)
		}},
		{"discard-crosses-deadline-error-still-latches", "deadline-crossing-discard-error", func(t *testing.T, d *handbackDriver) {
			d.next(t, "CTL-ERR=true")
			d.next(t, "CTL-ENTRY-EXIT=false")
			if line := d.next(t, "CTL-CREDS="); line != "CTL-CREDS=" {
				t.Fatalf("a failed post-deadline discard wrote a credential: %q", line)
			}
			d.next(t, "CTL-REPORTS=0")
			if line := d.next(t, "CTL-DIAGS="); line != "CTL-DIAGS=1" {
				t.Fatalf("a failed post-deadline discard did not latch a diagnostic: %q", line)
			}
			d.next(t, `CTL-DIAG="terminal handback failed\n"`)
			if line := d.next(t, "CTL-FRONT-ENTRY="); !strings.Contains(line, "=false") {
				t.Fatalf("a failed post-deadline discard moved the front: %q", line)
			}
			if line := d.next(t, "CTL-ADMITS="); line != "CTL-ADMITS=0" {
				t.Fatalf("a failed post-deadline discard requested admission: %q", line)
			}
			d.expectExit(t, 125)
		}},
		{"discard-crosses-deadline-budget-sample-never-zero", "deadline-crossing-budget", func(t *testing.T, d *handbackDriver) {
			d.next(t, "CTL-ERR=true")
			d.next(t, "CTL-ENTRY-EXIT=false")
			if line := d.next(t, "CTL-CREDS="); line != "CTL-CREDS=" {
				t.Fatalf("a post-deadline budget sample wrote a credential: %q", line)
			}
			d.next(t, "CTL-REPORTS=0")
			if line := d.next(t, "CTL-DIAGS="); line != "CTL-DIAGS=0" {
				t.Fatalf("a crossing budget sample latched a diagnostic: %q", line)
			}
			if line := d.next(t, "CTL-FRONT-ENTRY="); !strings.Contains(line, "=false") {
				t.Fatalf("a crossing budget sample moved the front: %q", line)
			}
			if line := d.next(t, "CTL-ADMITS="); line != "CTL-ADMITS=1" {
				t.Fatalf("budget sample did not attempt one admission with its positive budget: %q", line)
			}
			if line := d.next(t, "CTL-ZERO-BUDGET-ADMITS="); line != "CTL-ZERO-BUDGET-ADMITS=0" {
				t.Fatalf("a crossing budget sample called Admit with a zero budget: %q", line)
			}
			d.expectExit(t, 127)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newHandbackDriverEnv(t, "handback-ctl", probeHandbackCtlModeEnv+"="+tc.ctlMode)
			tc.check(t, d)
		})
	}
}

// TestRecordFailure__MonotonicReportBudget pins the proxy's failure-path
// decision at the exact boundaries: report allowed through t0+16s with the
// remaining budget capped at t0+25s, no report past it, and the diagnostic
// always sent once with no credential and no opposite result.
func TestRecordFailure__MonotonicReportBudget(t *testing.T) {
	const t0 = int64(time.Second) * 1000
	for _, tc := range []struct {
		name        string
		hasT0       bool
		now         int64
		wantReports int
		wantBudget  time.Duration
	}{
		{"no-t0-full-budget", false, t0, 1, 10 * time.Second},
		{"at-15s-full-10s", true, t0 + int64(15*time.Second), 1, 10 * time.Second},
		{"at-16s-9s", true, t0 + int64(16*time.Second), 1, 9 * time.Second},
		{"past-16s-no-report", true, t0 + int64(16*time.Second) + 1, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := &testHandbackControl{hasT0: tc.hasT0, t0: t0, nowNs: tc.now}
			term := &proxyTerminal{ctl: fc, mono: fc.now}
			term.recordFailure()
			if len(fc.creds) != 0 {
				t.Fatalf("failure path wrote credential %v", fc.creds)
			}
			if len(fc.reports) != tc.wantReports {
				t.Fatalf("reports = %v, want %d", fc.reports, tc.wantReports)
			}
			if tc.wantReports == 1 {
				r := fc.reports[0]
				if r.result != sandbox.HandbackResultFailed {
					t.Fatalf("report result = %d, want failed", r.result)
				}
				if r.budget != tc.wantBudget {
					t.Fatalf("report budget = %v, want %v", r.budget, tc.wantBudget)
				}
			}
			if len(fc.diags) != 1 || fc.diags[0] != sandbox.HandbackFailedDiagnostic {
				t.Fatalf("diagnostics = %q, want one frozen line", fc.diags)
			}
		})
	}
}

// TestNotifyDone__BudgetStaysInsideTheStepsDeadline pins the best-effort done
// notification budget: at most 100ms and never past t0+25s.
func TestNotifyDone__BudgetStaysInsideTheStepsDeadline(t *testing.T) {
	const t0 = int64(time.Second) * 1000
	fc := &testHandbackControl{hasT0: true, t0: t0, nowNs: t0 + int64(24*time.Second)}
	(&proxyTerminal{ctl: fc, mono: fc.now}).notifyDone()
	if len(fc.reports) != 1 || fc.reports[0].budget != 100*time.Millisecond {
		t.Fatalf("done report = %v, want one 100ms notification", fc.reports)
	}
	fc2 := &testHandbackControl{hasT0: true, t0: t0, nowNs: t0 + int64(25*time.Second)}
	(&proxyTerminal{ctl: fc2, mono: fc2.now}).notifyDone()
	if len(fc2.reports) != 0 {
		t.Fatalf("done notification sent past t0+25s: %v", fc2.reports)
	}
}

// TestWatchEntryExit__T0CancelsTheRemoteContext asserts the production t0
// watcher cancels the remote session context immediately on frameT0, so the
// proxy starts the C-15 steps without waiting for the remote job.
func TestWatchEntryExit__T0CancelsTheRemoteContext(t *testing.T) {
	fc := &testHandbackControl{exitCh: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := watchEntryExit(fc, ctx.Done(), cancel)
	select {
	case <-ctx.Done():
		t.Fatal("context cancelled before t0")
	case <-time.After(10 * time.Millisecond):
	}
	close(fc.exitCh)
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("t0 did not cancel the remote session context")
	}
	if !w.seen.Load() {
		t.Fatal("t0 was not recorded")
	}
	// A pipe session has no control channel and therefore no t0 watcher.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	w2 := watchEntryExit(nil, ctx2.Done(), cancel2)
	if w2.seen.Load() {
		t.Fatal("a control-less session recorded an entry exit")
	}
	select {
	case <-ctx2.Done():
		t.Fatal("a control-less session was cancelled")
	default:
	}
}

// TestProxyTerminal__TakeoverMustBeConfirmedBeforePassthrough asserts the
// production confirmation gate: a refused takeover never marks the execution
// as taken over, so no passthrough is installed and no handover failure can be
// latched as if the supervisor had confirmed the claim.
func TestProxyTerminal__TakeoverMustBeConfirmedBeforePassthrough(t *testing.T) {
	refused := &testHandbackControl{takeoverErr: errors.New("takeover refused")}
	term := &proxyTerminal{ctl: refused, captured: &unix.Termios{}}
	if term.confirmTakeoverLocked() {
		t.Fatal("refused takeover was accepted")
	}
	if term.takeoverSent {
		t.Fatal("refused takeover marked the execution as confirmed")
	}
	ok := &testHandbackControl{}
	term2 := &proxyTerminal{ctl: ok, captured: &unix.Termios{}}
	if !term2.confirmTakeoverLocked() || !term2.takeoverSent {
		t.Fatal("confirmed takeover was not recorded")
	}
}

// TestRecordFailure__DiagnosticTightensAtT0Plus27 pins the production
// diagnostic deadline: at most 2s and never past t0+27s; at or past t0+27s no
// diagnostic is sent, so the client supplements the fixed failure line once.
func TestRecordFailure__DiagnosticTightensAtT0Plus27(t *testing.T) {
	const t0 = int64(1000 * time.Second)
	for _, tc := range []struct {
		name       string
		now        int64
		wantBudget time.Duration
		wantDiags  int
	}{
		{"inside-diag-window-full-2s", t0 + int64(20*time.Second), 2 * time.Second, 1},
		{"capped-at-t0-plus-27s", t0 + int64(26*time.Second), time.Second, 1},
		{"at-t0-plus-27s-no-diagnostic", t0 + int64(27*time.Second), 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := &testHandbackControl{hasT0: true, t0: t0, nowNs: tc.now}
			term := &proxyTerminal{ctl: fc, mono: fc.now}
			term.recordFailure()
			if len(fc.diags) != tc.wantDiags {
				t.Fatalf("diagnostics = %d, want %d", len(fc.diags), tc.wantDiags)
			}
			if tc.wantDiags == 1 && fc.diagBudgets[0] != tc.wantBudget {
				t.Fatalf("diagnostic budget = %v, want %v", fc.diagBudgets[0], tc.wantBudget)
			}
		})
	}
}
