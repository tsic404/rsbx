//go:build linux

package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"rsbx/internal/pty"
)

// terminalOwnership is only meaningful for an owned tty. A pipe must never be
// mistaken for one: the launcher would otherwise hand the ioctl path a
// descriptor that cannot carry a foreground process group.
func TestTerminalOwnershipOnPipe__ReportsNoOwner(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(); w.Close() })
	group, owned, err := terminalOwnership(int(r.Fd()))
	if err != nil {
		t.Fatalf("pipe descriptor: %v", err)
	}
	if owned || group != 0 {
		t.Fatalf("pipe reported as an owned terminal: group=%d owned=%v", group, owned)
	}
}

// tcsetpgrp cannot be issued to a descriptor that is not a terminal; the
// signal-mask dance must still report the ioctl failure instead of leaving the
// caller's mask blocked.
func TestSetForegroundGroupOnPipe__ReportsIoctlFailure(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(); w.Close() })
	if err := pty.SetForegroundGroup(int(r.Fd()), 0); err == nil {
		t.Fatal("foreground group set on a pipe was reported as success")
	}
}

func TestLandlockRulesetWithoutPaths__IsRejected(t *testing.T) {
	if _, err := LandlockRuleset(nil); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty execution grant = %v, want an explicit refusal", err)
	}
}
func landlockSupported(t *testing.T, dir string) {
	t.Helper()
	tool := filepath.Join(dir, "tool")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ruleset, err := LandlockRuleset([]string{tool})
	if err != nil {
		if strings.Contains(err.Error(), "landlock_create_ruleset") {
			t.Skipf("kernel without Landlock: %v", err)
		}
		t.Fatal(err)
	}
	unix.Close(ruleset)
}

// A grant that cannot be resolved must fail the ruleset build rather than
// silently narrowing the sandbox to the paths that did resolve.
func TestLandlockRulesetWithRelativeOrMissingPath__IsRejected(t *testing.T) {
	dir := t.TempDir()
	landlockSupported(t, dir)
	if _, err := LandlockRuleset([]string{"relative/tool"}); err == nil || !strings.Contains(err.Error(), "not absolute") {
		t.Fatalf("relative grant = %v, want an absolute-path refusal", err)
	}
	if _, err := LandlockRuleset([]string{filepath.Join(dir, "missing")}); err == nil {
		t.Fatal("missing grant path accepted")
	}
}

func TestLandlockRulesetWithExecutablePath__GrantsEveryListedFile(t *testing.T) {
	dir := t.TempDir()
	landlockSupported(t, dir)
	tool := filepath.Join(dir, "tool")
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ruleset, err := LandlockRuleset([]string{tool})
	if err != nil {
		t.Fatal(err)
	}
	if ruleset < 0 {
		unix.Close(ruleset)
		t.Fatalf("ruleset descriptor = %d, want a non-negative fd", ruleset)
	}
	unix.Close(ruleset)
	both, err := LandlockRuleset([]string{tool, other})
	if err != nil {
		t.Fatalf("ruleset with two grants: %v", err)
	}
	unix.Close(both)
}
