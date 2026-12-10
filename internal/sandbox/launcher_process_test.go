package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// launchEntrySpec is the smallest spec the controller-side launch preflight
// accepts: an absolute pinned root, an entry, and argv.
func launchEntrySpec(t *testing.T, mount, target string) *launchSpec {
	t.Helper()
	return &launchSpec{
		Mount:       mount,
		RootFD:      rootFD,
		AssetDirFD:  assetDirFD,
		Target:      target,
		Argv:        []string{target},
		Env:         []string{"PATH=/usr/bin:/bin"},
		Cwd:         "/",
		ExecPaths:   []string{"/bin/true"},
		LocalAllow:  []string{"/bin/true"},
		UnshareUser: true,
		UID:         os.Getuid(),
		GID:         os.Getgid(),
	}
}

// The launcher's own non-FUSE refusal is judged through the callable seam in
// TestVerifyRootMountIdentities__AreChecked; that is the unit result. This
// test only adds the child-process observation, so it is an integration test:
// it needs unprivileged namespaces and skips when the kernel refuses them
// instead of counting that refusal as a non-FUSE rejection.
func TestLaunchNonFUSEMount__RefusesWithoutRunningEntry(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a private PID namespace is not a unit-test boundary")
	}
	plan, root := covAAssetPlan(t)
	plan.Mount = filepath.Join(root, "view")
	if err := os.Mkdir(plan.Mount, 0o755); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(root, "entry-ran")
	target := filepath.Join(root, "entry.sh")
	body := "#!/bin/sh\ntouch " + sentinel + "\n"
	if err := os.WriteFile(target, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// The launcher inherits the controller's stderr; capture the reason the
	// child prints instead of inferring it from a shared exit status.
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldStderr := os.Stderr
	os.Stderr = stderrW
	code, launchErr := plan.launch(ctx, launchEntrySpec(t, plan.Mount, target))
	os.Stderr = oldStderr
	stderrW.Close()
	childErr, _ := io.ReadAll(stderrR)
	stderrR.Close()
	if launchErr != nil {
		if strings.Contains(launchErr.Error(), "start sandbox PID 1") {
			t.Skipf("this kernel does not create the launcher's namespaces: %v", launchErr)
		}
		t.Fatalf("launch failure = %v", launchErr)
	}
	if code != 126 {
		t.Fatalf("launcher exit = %d, want its pinned-root refusal status 126", code)
	}
	if !strings.Contains(string(childErr), "pinned root is not the prepared FUSE mount") {
		t.Fatalf("launcher did not name the non-FUSE root refusal: %q", childErr)
	}
	if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
		t.Fatalf("entry program ran despite the refused root: %v", statErr)
	}
}

// The controller owns the child's lifetime: cancelling the caller's context
// before the launch starts must not leave a launcher behind.
func TestLaunchWithCanceledContext__ReturnsWithoutStarting(t *testing.T) {
	plan, root := covAAssetPlan(t)
	plan.Mount = filepath.Join(root, "view")
	if err := os.Mkdir(plan.Mount, 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	code, err := plan.launch(ctx, launchEntrySpec(t, plan.Mount, "/bin/true"))
	if code != 127 || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled launch = (%d, %v), want (127, context canceled)", code, err)
	}
}

// The launcher entry refuses a payload it cannot parse, and it does so with
// the launcher's own status instead of running the test suite of the binary
// it was started from.
func TestLauncherMalformedSpec__Exits126(t *testing.T) {
	code, output := covRunLauncherChild(t, []byte("{not json"))
	if code != 126 {
		t.Fatalf("launcher exit = %d, want 126; output:\n%s", code, output)
	}
	if !strings.Contains(output, "parse spec") {
		t.Fatalf("launcher did not name the parse failure:\n%s", output)
	}
}

// A launcher that is not PID 1 of its own namespace must refuse: the tracer
// would otherwise supervise processes it does not own.
func TestLauncherOutsidePrivatePIDNamespace__Refuses126(t *testing.T) {
	ids := map[string]string{}
	for _, name := range namespaceNames {
		ids[name] = "mnt:[4026531840]"
	}
	spec, err := json.Marshal(&launchSpec{
		Mount:        "/tmp",
		RootFD:       rootFD,
		AssetDirFD:   assetDirFD,
		Assets:       []execAsset{{Path: "/bin/true"}},
		Target:       "/bin/true",
		Argv:         []string{"/bin/true"},
		ExecPaths:    []string{"/bin/true"},
		LocalAllow:   []string{"/bin/true"},
		NamespaceIDs: ids,
	})
	if err != nil {
		t.Fatal(err)
	}
	code, output := covRunLauncherChild(t, spec)
	if code != 126 {
		t.Fatalf("launcher exit = %d, want 126; output:\n%s", code, output)
	}
	if !strings.Contains(output, "not PID 1") {
		t.Fatalf("launcher did not name the PID namespace refusal:\n%s", output)
	}
}

// covRunLauncherChild starts this test binary as the production launcher with
// the sealed-spec descriptor it expects, then reports its exit status.
func covRunLauncherChild(t *testing.T, spec []byte) (int, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(spec); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, launchFlag, "3")
	cmd.ExtraFiles = []*os.File{r}
	cmd.Env = os.Environ()
	output, runErr := cmd.CombinedOutput()
	r.Close()
	if ctx.Err() != nil {
		t.Fatalf("launcher did not exit within the deadline: %s", output)
	}
	var exitErr *exec.ExitError
	if !errors.As(runErr, &exitErr) {
		if runErr == nil {
			return 0, string(output)
		}
		t.Fatalf("launcher did not start: %v", runErr)
	}
	if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal()), string(output)
	}
	return exitErr.ExitCode(), string(output)
}
