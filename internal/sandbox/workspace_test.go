package sandbox

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"rsbx/internal/rpc"
)

// A declared workspace replaces the caller's own working directory: the
// session starts at the path in the daemon's tree, not wherever rsbx happened
// to be launched from.
func TestSetWorkspace__BecomesStartDir(t *testing.T) {
	plan, dir := testPlan(t, []string{"/bin/sh"}, nil)
	ws := filepath.Join(dir, "daemon-tree", "tasks", "17")
	if err := plan.SetWorkspace(ws, ""); err != nil {
		t.Fatal(err)
	}
	got, err := plan.startDir()
	if err != nil {
		t.Fatal(err)
	}
	if got != ws {
		t.Fatalf("start directory = %s, want %s", got, ws)
	}
}

// A workspace inside a tree this machine declares local is local content, so
// remote commands could not reach it; the declaration is refused.
func TestWorkspaceInsideLocalTree__IsRejected(t *testing.T) {
	private := t.TempDir()
	plan, _ := testPlan(t, []string{"/bin/sh"}, []string{private})
	if err := plan.SetWorkspace(filepath.Join(private, "ws"), ""); err == nil {
		t.Fatal("workspace inside a local tree accepted")
	}
}

// A seed living in a local tree is private material; it must not travel
// through the initialization channel.
func TestWorkspaceWithPrivateSeed__IsRejected(t *testing.T) {
	private := t.TempDir()
	if err := os.WriteFile(filepath.Join(private, "private.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, _ := testPlan(t, []string{"/bin/sh"}, []string{private})
	if err := plan.SetWorkspace(filepath.Join(t.TempDir(), "ws"), private); err == nil {
		t.Fatal("private seed accepted")
	}
}

// Reserved paths are session facilities or kernel views, not daemon content:
// a workspace cannot be created there.
func TestWorkspaceAtReservedPath__IsRejected(t *testing.T) {
	plan, _ := testPlan(t, []string{"/bin/sh"}, nil)
	for _, path := range []string{
		BrokerDir + "/ws",
		HelperDir + "/ws",
		"/proc/ws",
		"/dev/ws",
	} {
		if err := plan.SetWorkspace(path, ""); err == nil {
			t.Errorf("reserved path %s accepted as a workspace", path)
		}
	}
}

// A daemon that accepts the connection and then stops answering must not hold
// the start open: cancelling the session closes the transport, which releases
// the pending request, and the initialization returns.
func TestEnsureWorkspaceCancelledContext__ReturnsAndClosesTransport(t *testing.T) {
	dir := tempDirOutsideTmp(t)
	sock := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{})
	closed := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		close(accepted)
		go func() {
			defer c.Close()
			// The cancellation may land before the client wrote its first
			// request, so the harness must treat any end of the connection —
			// an immediate EOF included — as the transport having been closed.
			// Reading a byte first would turn that ordering into a spurious
			// "transport was not closed" failure.
			defer close(closed)
			_, _ = io.Copy(io.Discard, c)
		}()
	}()
	plan, _ := testPlan(t, []string{"/bin/sh"}, nil)
	plan.Remote = rpc.NewFS(rpc.Target{Socket: sock})
	t.Cleanup(func() { _ = plan.Remote.Close() })
	if err := plan.SetWorkspace(filepath.Join(dir, "daemon-tree", "tasks", "17"), ""); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- plan.EnsureWorkspace(ctx) }()
	select {
	case <-accepted:
	case <-time.After(10 * time.Second):
		t.Fatal("initialization never reached the daemon")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("initialization returned %v, want cancellation", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("initialization did not return after cancellation")
	}
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("session transport was not closed")
	}
}

// An exception reassigns ownership of the files, not the private-local
// conflict: a workspace or seed under a path the exception hands to the
// daemon is still inside a tree this machine declares, so it is refused before
// initialization.
func TestWorkspaceInsideException__IsStillRejected(t *testing.T) {
	private := t.TempDir()
	plan, _ := testPlan(t, []string{"/bin/sh"}, []string{private})
	plan.Cfg.Local.ExcludePaths = []string{filepath.Join(private, "skills")}
	if err := plan.SetWorkspace(filepath.Join(private, "skills", "ws"), ""); err == nil {
		t.Fatal("workspace inside an exception accepted")
	}
}

// The seed channel carries this machine's private material; an exception does
// not make the local seed acceptable for the daemon's tree.
func TestWorkspaceWithSeedInsideException__IsStillRejected(t *testing.T) {
	private := t.TempDir()
	seed := filepath.Join(private, "skills", "seed")
	if err := os.MkdirAll(seed, 0o700); err != nil {
		t.Fatal(err)
	}
	plan, _ := testPlan(t, []string{"/bin/sh"}, []string{private})
	plan.Cfg.Local.ExcludePaths = []string{filepath.Join(private, "skills")}
	if err := plan.SetWorkspace(filepath.Join(t.TempDir(), "ws"), seed); err == nil {
		t.Fatal("seed inside an exception accepted")
	}
}

// The conflict check reads the local declarations without the exceptions, so a
// workspace under a not-yet-matched local glob is refused even when the
// exception would hand the exact subtree to the daemon.
func TestWorkspaceInsideUnmatchedGlobException__IsRejected(t *testing.T) {
	plan, dir := testPlan(t, []string{"/bin/sh"}, nil)
	plan.Cfg.Local.Paths = []string{filepath.Join(dir, "tasks", "*", "home")}
	plan.Cfg.Local.ExcludePaths = []string{filepath.Join(dir, "tasks", "*", "home", "skills")}
	ws := filepath.Join(dir, "tasks", "r", "home", "skills", "ws")
	if err := plan.SetWorkspace(ws, ""); err == nil {
		t.Fatal("workspace under an unmatched glob exception accepted")
	}
	// The same workspace outside the declaration is still accepted: the
	// refusal comes from the local rules, not the reserved path.
	outside := filepath.Join(dir, "tasks", "r", "other", "ws")
	if err := plan.SetWorkspace(outside, ""); err != nil {
		t.Fatalf("workspace outside the declarations rejected: %v", err)
	}
}
