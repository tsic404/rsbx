//go:build linux

package sandbox

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"rsbx/internal/pty"
)

// TestTerminalInputProbe is a subprocess entry point for
// TestDiscardPendingInput__OnlyWhileThisGroupOwnsTheTerminal. It owns a pty as
// its controlling terminal and reports what the cancel path does to a line that
// is queued while it is the owner, then while another group owns it.
func TestTerminalInputProbe(t *testing.T) {
	if os.Getenv("RSBX_TEST_TERMINAL_INPUT_PROBE") == "" {
		return
	}
	report := bufio.NewWriter(os.NewFile(3, "probe-report"))
	say := func(format string, args ...any) {
		fmt.Fprintf(report, format+"\n", args...)
		report.Flush()
	}
	// A flush from a background process group raises SIGTTOU. Handle it so the
	// probe keeps running and can report that it arrived at all: an owner check
	// that is missing shows up as a stray job-control signal, not as lost data.
	var jobControl atomic.Int32
	ttou := make(chan os.Signal, 4)
	signal.Notify(ttou, syscall.SIGTTOU)
	go func() {
		for range ttou {
			jobControl.Add(1)
		}
	}()
	readable := func() bool {
		poll := []unix.PollFd{{Fd: 0, Events: unix.POLLIN}}
		n, err := unix.Poll(poll, 100)
		return err == nil && n > 0
	}
	// The line the test typed is queued for this session leader.
	say("READY")
	time.Sleep(200 * time.Millisecond)
	if !readable() {
		say("NO-LINE")
		os.Exit(0)
	}
	// Hand the foreground to a process group this one is not part of: the queued
	// line now belongs to that owner, not to this cancelled session start.
	other := exec.Command("/bin/sleep", "30")
	other.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := other.Start(); err != nil {
		say("NO-FOREIGN-GROUP %v", err)
		os.Exit(0)
	}
	defer func() {
		_ = other.Process.Kill()
		_, _ = other.Process.Wait()
	}()
	otherGroup, err := unix.Getpgid(other.Process.Pid)
	if err != nil {
		say("NO-FOREIGN-GROUP %v", err)
		os.Exit(0)
	}
	if err := pty.SetForegroundGroup(0, otherGroup); err != nil {
		say("NO-FOREIGN-GROUP %v", err)
		os.Exit(0)
	}
	_, owned := ownedForeground()
	say("FOREIGN-OWNED=%t job-control=%d", owned, jobControl.Load())
	DiscardPendingInput()
	if !readable() {
		say("FOREIGN-DISCARDED")
	}
	// Back in the foreground, the same call is the cancel path's duty.
	own := unix.Getpgrp()
	if err := pty.SetForegroundGroup(0, own); err != nil {
		say("NO-OWN-GROUP %v", err)
		os.Exit(0)
	}
	_, owned = ownedForeground()
	say("OWN-OWNED=%t", owned)
	DiscardPendingInput()
	if readable() {
		say("OWN-SURVIVED")
	} else {
		say("OWN-DISCARDED")
	}
	// Once the entry held the terminal, a cancel is not a cancelled start: the
	// queue is the entry's even after the launcher has taken the foreground
	// back, which makes this process look like the owner again.
	say("READY-ESTABLISHED")
	time.Sleep(200 * time.Millisecond)
	established := &Plan{}
	established.entryHeldTerminal.Store(true)
	established.DiscardStartInput()
	if readable() {
		say("ESTABLISHED-SURVIVED")
	} else {
		say("ESTABLISHED-DISCARDED")
	}
	say("DONE")
	os.Exit(0)
}

// A cancelled start may clear the input it queued, and only that: once the entry
// has the foreground the queue is the entry's and a cancel must leave it alone.
func TestDiscardPendingInput__OnlyWhileThisGroupOwnsTheTerminal(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a real pseudo-terminal is not a unit test")
	}
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	reportR, reportW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reportR.Close()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(executable, "-test.run=^TestTerminalInputProbe$")
	cmd.Env = append(os.Environ(), "RSBX_TEST_TERMINAL_INPUT_PROBE=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.ExtraFiles = []*os.File{reportW}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reportW.Close()
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	lines := make(chan string, 16)
	go func() {
		scanner := bufio.NewScanner(reportR)
		for scanner.Scan() {
			lines <- scanner.Text()
		}
		close(lines)
	}()
	next := func() string {
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatal("probe report closed early")
			}
			return line
		case <-time.After(10 * time.Second):
			t.Fatal("probe stopped reporting")
			return ""
		}
	}
	if line := next(); line != "READY" {
		t.Fatalf("probe did not become ready: %q", line)
	}
	// The line is typed while the probe still owns the terminal.
	if _, err := master.Write([]byte("echo OLD\r")); err != nil {
		t.Fatal(err)
	}
	for {
		line := next()
		switch {
		case strings.HasPrefix(line, "FOREIGN-"):
			if line != "FOREIGN-OWNED=false job-control=0" {
				t.Fatalf("the cancel path still claimed input the entry's group owned: %q", line)
			}
		case line == "OWN-OWNED=false":
			t.Fatal("the cancel path disowned input this caller still owned")
		case line == "OWN-SURVIVED":
			t.Fatal("a cancel left the cancelled start's own input queued")
		case line == "READY-ESTABLISHED":
			// The line is typed while the entry owns the terminal.
			if _, err := master.Write([]byte("echo KEEP\r")); err != nil {
				t.Fatal(err)
			}
		case line == "ESTABLISHED-DISCARDED":
			t.Fatal("a cancel of an established session cleared the entry's queue")
		case line == "DONE":
			return
		case line == "NO-LINE", line == "NO-FOREIGN-GROUP", line == "NO-OWN-GROUP":
			t.Fatalf("probe could not set up the case: %q", line)
		}
	}
}
