package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"rsbx/internal/daemon"
)

// The helper entry below is a test-binary subprocess entrypoint, not a
// production self-test. main() parses flags and exits, so its behavior can
// only be observed from a child process.
func TestRsbxMainHelper(t *testing.T) {
	mode := os.Getenv("RSBX_TEST_RSBX_MAIN")
	if mode == "" {
		return
	}
	switch mode {
	case "version":
		os.Args = []string{"rsbx", "-version"}
	case "launcher-missing-descriptor":
		os.Args = []string{"rsbx", "-rsbx-launch-fd"}
	case "filesystem-bad-descriptor":
		os.Args = []string{"rsbx", "-rsbx-filesystem-fd", "2"}
	case "check":
		os.Args = []string{"rsbx", "check", "--config", os.Getenv("RSBX_TEST_CHECK_CONFIG")}
	default:
		t.Fatalf("unknown helper mode %q", mode)
	}
	main()
}

// A child that served a real session would hang, so every helper invocation
// has a deadline; its exit status is the observation.
func rsbxTestRunMainHelper(t *testing.T, mode string) (int, string) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestRsbxMainHelper$")
	cmd.Env = append(os.Environ(), "RSBX_TEST_RSBX_MAIN="+mode)
	cmd.Dir = t.TempDir()
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("helper %q timed out: %s", mode, output)
	}
	if err == nil {
		return 0, string(output)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("helper %q did not start: %v", mode, err)
	}
	return exitErr.ExitCode(), string(output)
}

func TestRsbxMainVersion__PrintsVersionAndExitsZero(t *testing.T) {
	code, output := rsbxTestRunMainHelper(t, "version")
	if code != 0 {
		t.Fatalf("exit = %d, want 0: %s", code, output)
	}
	if want := "rsbx " + version + "\n"; output != want {
		t.Fatalf("stdout = %q, want %q", output, want)
	}
}

// The launcher flag is read before the public flag set exists, so a malformed
// internal invocation must refuse there instead of printing usage.
func TestRsbxMainLauncherFlagWithoutDescriptor__RefusesWithStatus127(t *testing.T) {
	code, output := rsbxTestRunMainHelper(t, "launcher-missing-descriptor")
	if code != 127 {
		t.Fatalf("exit = %d, want 127: %s", code, output)
	}
	if !strings.Contains(output, "launch: missing spec descriptor") {
		t.Fatalf("output does not name the missing descriptor: %q", output)
	}
}

func TestRsbxMainFilesystemDescriptorBelowThree__RefusesWithStatus127(t *testing.T) {
	code, output := rsbxTestRunMainHelper(t, "filesystem-bad-descriptor")
	if code != 127 {
		t.Fatalf("exit = %d, want 127: %s", code, output)
	}
	if !strings.Contains(output, "invalid filesystem spec descriptor") {
		t.Fatalf("output does not name the bad descriptor: %q", output)
	}
}

func TestInterruptedError__NamesTheSignal(t *testing.T) {
	if got, want := (interrupted{syscall.SIGTERM}).Error(), "terminated"; got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
}

func TestInterruptedCode__UsesSignalStatusOnlyForInterruptions(t *testing.T) {
	cases := []struct {
		name string
		ctx  func() context.Context
		want int
	}{
		{"no cause", func() context.Context { return context.Background() }, 1},
		{"plain error", func() context.Context {
			ctx, cancel := context.WithCancelCause(context.Background())
			cancel(errors.New("worker fault"))
			return ctx
		}, 1},
		{"sigterm", func() context.Context {
			ctx, cancel := context.WithCancelCause(context.Background())
			cancel(interrupted{syscall.SIGTERM})
			return ctx
		}, 128 + int(syscall.SIGTERM)},
		{"sigint", func() context.Context {
			ctx, cancel := context.WithCancelCause(context.Background())
			cancel(interrupted{syscall.SIGINT})
			return ctx
		}, 128 + int(syscall.SIGINT)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := interruptedCode(tc.ctx()); got != tc.want {
				t.Fatalf("interruptedCode = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestReport__WritesDiagnosticToStderrAndReturnsOne(t *testing.T) {
	stderr := rsbxTestCaptureStderr(t, func() {
		if code := report(errors.New("boom")); code != 1 {
			t.Fatalf("report returned %d, want 1", code)
		}
	})
	if want := "rsbx: boom\n"; stderr != want {
		t.Fatalf("stderr = %q, want %q", stderr, want)
	}
}

// A cleanup fault after the entry has ended is a diagnostic, not a result: the
// caller still observes the entry's own status, because the frozen criterion
// fixes that status once the handback succeeds.
func TestFinishSession__KeepsEntryStatusWhenCleanupFails(t *testing.T) {
	for _, entryStatus := range []int{0, 7} {
		t.Run(fmt.Sprintf("entry-%d", entryStatus), func(t *testing.T) {
			stderr := rsbxTestCaptureStderr(t, func() {
				got := finishSession(entryStatus, func() error {
					return errors.New("unmount: device or resource busy")
				})
				if got != entryStatus {
					t.Fatalf("finishSession = %d, want the entry status %d", got, entryStatus)
				}
			})
			if want := "rsbx: session cleanup: unmount: device or resource busy\n"; stderr != want {
				t.Fatalf("cleanup diagnostic = %q, want %q", stderr, want)
			}
		})
	}
}

func TestFinishSession__CleanReleaseReturnsEntryStatusWithoutDiagnostic(t *testing.T) {
	for _, entryStatus := range []int{0, 7, 125} {
		t.Run(fmt.Sprintf("entry-%d", entryStatus), func(t *testing.T) {
			stderr := rsbxTestCaptureStderr(t, func() {
				if got := finishSession(entryStatus, func() error { return nil }); got != entryStatus {
					t.Fatalf("finishSession = %d, want the entry status %d", got, entryStatus)
				}
			})
			if stderr != "" {
				t.Fatalf("clean release wrote a diagnostic: %q", stderr)
			}
		})
	}
}

func rsbxTestCaptureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	t.Cleanup(func() { os.Stderr = old })
	fn()
	os.Stderr = old
	w.Close()
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	return string(out)
}

// The dump has to appear as a file the caller outside the sandbox can read,
// because a stalled session may no longer be able to write its own stderr.
func TestInstallGoroutineDump__WritesStackFileOnSIGUSR2(t *testing.T) {
	t.Setenv("RSBX_STACK_FILE", filepath.Join(t.TempDir(), "stack.txt"))
	rsbxTestStopGoroutineDump(t)
	installGoroutineDump()
	if err := syscall.Kill(os.Getpid(), syscall.SIGUSR2); err != nil {
		t.Fatal(err)
	}
	body := rsbxTestWaitForFile(t, os.Getenv("RSBX_STACK_FILE"))
	if !strings.Contains(body, "goroutine ") {
		t.Fatalf("stack file does not contain a goroutine dump: %q", body)
	}
}

// A dump path that cannot be opened yet must not end the dump goroutine: the
// next signal writes the stack once the path becomes usable.
func TestInstallGoroutineDumpUnwritablePath__RetriesOnNextSignal(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "late")
	path := filepath.Join(dir, "stack.txt")
	t.Setenv("RSBX_STACK_FILE", path)
	rsbxTestStopGoroutineDump(t)
	installGoroutineDump()
	if err := syscall.Kill(os.Getpid(), syscall.SIGUSR2); err != nil {
		t.Fatal(err)
	}
	// Give the first attempt time to fail before creating the directory, so a
	// file that appears later proves the retry, not a delayed first write.
	time.Sleep(50 * time.Millisecond)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("dump file exists before its directory did: %v", err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGUSR2); err != nil {
		t.Fatal(err)
	}
	if body := rsbxTestWaitForFile(t, path); !strings.Contains(body, "goroutine ") {
		t.Fatalf("stack file does not contain a goroutine dump: %q", body)
	}
}

// rsbxTestStopGoroutineDump restores the default SIGUSR2 action after the
// test. Any dump goroutine from this test is left blocked on its own channel:
// it holds no file and the process is about to end.
func rsbxTestStopGoroutineDump(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { signal.Reset(syscall.SIGUSR2) })
}

func rsbxTestWaitForFile(t *testing.T, path string) string {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		data, err := os.ReadFile(path)
		if err == nil && len(data) > 0 {
			return string(data)
		}
		if time.Now().After(deadline) {
			t.Fatalf("no goroutine dump in %s after 2s (last error %v)", path, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The test build directory holds the test binary, which is where runCLI looks
// for the helper programs next to its own executable.
func rsbxTestInstallHelpers(t *testing.T) string {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(executable))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"rsbx-tramp", "rsbx-guard"} {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path); err == nil {
			continue
		}
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Skipf("cannot stage sandbox helpers next to the test binary: %v", err)
		}
		t.Cleanup(func() { os.Remove(path) })
	}
	return dir
}

// rsbxTestPlanConfig writes a configuration whose session plan compiles
// without a daemon: one local program, an explicit entry and a scratch mount.
func rsbxTestPlanConfig(t *testing.T) (path, socket, mount string) {
	t.Helper()
	dir := t.TempDir()
	socket = filepath.Join(dir, "daemon.sock")
	mount = filepath.Join(dir, "view")
	cache := filepath.Join(dir, "cache")
	body := fmt.Sprintf(`[daemon]
transport = "unix"
socket = %q

[local]
allow = ["/bin/true"]
entry = "/bin/true"

[sandbox]
mount = %q
cache = %q
unshare_user = false
`, socket, mount, cache)
	return rsbxTestWriteConfig(t, body), socket, mount
}

func rsbxTestWriteConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// runCLI registers its flags on the package flag set, so each in-process
// invocation needs a fresh set: a second registration on the same set panics.
func rsbxTestRunCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		outR.Close()
		outW.Close()
		t.Fatal(err)
	}
	oldArgs, oldStdout, oldStderr, oldFlags := os.Args, os.Stdout, os.Stderr, flag.CommandLine
	flag.CommandLine = flag.NewFlagSet("rsbx", flag.ContinueOnError)
	os.Args = append([]string{"rsbx"}, args...)
	os.Stdout, os.Stderr = outW, errW
	t.Cleanup(func() {
		os.Args, os.Stdout, os.Stderr, flag.CommandLine = oldArgs, oldStdout, oldStderr, oldFlags
	})
	code = runCLI()
	os.Args, os.Stdout, os.Stderr, flag.CommandLine = oldArgs, oldStdout, oldStderr, oldFlags
	outW.Close()
	errW.Close()
	out, err := io.ReadAll(outR)
	if err != nil {
		t.Fatal(err)
	}
	errOut, err := io.ReadAll(errR)
	if err != nil {
		t.Fatal(err)
	}
	outR.Close()
	errR.Close()
	return code, string(out), string(errOut)
}

func TestRunCLIVersion__PrintsVersionWithoutTouchingConfiguration(t *testing.T) {
	code, stdout, stderr := rsbxTestRunCLI(t, "-version")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr)
	}
	if want := "rsbx " + version + "\n"; stdout != want {
		t.Fatalf("stdout = %q, want %q", stdout, want)
	}
}

func TestRunCLINoMount__PrintsComputedPlanAndExitsZero(t *testing.T) {
	dir := rsbxTestInstallHelpers(t)
	configPath, socket, mount := rsbxTestPlanConfig(t)
	code, stdout, stderr := rsbxTestRunCLI(t, "-config", configPath, "-no-mount")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr)
	}
	want := []string{
		"mount:       " + mount + "\n",
		"trampoline:  " + filepath.Join(dir, "rsbx-tramp") + "\n",
		"daemon:      " + socket + "\n",
		"user ns:     false\n",
		"workspace:   none\n",
		"local (1):\n  /bin/true\n",
	}
	for _, fragment := range want {
		if !strings.Contains(stdout, fragment) {
			t.Fatalf("plan does not contain %q:\n%s", fragment, stdout)
		}
	}
	if strings.Contains(stdout, ",user") {
		t.Fatalf("plan claims a user namespace the configuration disabled:\n%s", stdout)
	}
	if stderr != "" {
		t.Fatalf("plan printing wrote diagnostics: %q", stderr)
	}
}

func TestRunCLINoMountWithWorkspace__NamesWorkspaceBeforeMount(t *testing.T) {
	rsbxTestInstallHelpers(t)
	configPath, _, _ := rsbxTestPlanConfig(t)
	code, stdout, stderr := rsbxTestRunCLI(t,
		"-config", configPath, "-no-mount", "-workspace", "/srv/rsbx-task")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr)
	}
	if want := "workspace:   /srv/rsbx-task (seed )\n"; !strings.Contains(stdout, want) {
		t.Fatalf("plan does not contain %q:\n%s", want, stdout)
	}
}

// A seed is copied into a directory that belongs to the daemon, so a seed
// without that directory names no destination and must be refused.
func TestRunCLIWorkspaceSeedWithoutWorkspace__Refuses(t *testing.T) {
	rsbxTestInstallHelpers(t)
	configPath, _, _ := rsbxTestPlanConfig(t)
	code, _, stderr := rsbxTestRunCLI(t, "-config", configPath, "-workspace-seed", t.TempDir())
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(stderr, "-workspace-seed requires -workspace") {
		t.Fatalf("refusal does not name the missing option: %q", stderr)
	}
}

func TestRunCLIWorkspaceNonAbsolute__ReportsWorkspaceError(t *testing.T) {
	rsbxTestInstallHelpers(t)
	configPath, _, _ := rsbxTestPlanConfig(t)
	code, _, stderr := rsbxTestRunCLI(t, "-config", configPath, "-no-mount", "-workspace", "relative/task")
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(stderr, `workspace path "relative/task" is not absolute`) {
		t.Fatalf("refusal does not explain the path: %q", stderr)
	}
}

func TestRunCLIUnparsableConfig__NamesFileAndLine(t *testing.T) {
	configPath := rsbxTestWriteConfig(t, "this is not a toml line\n")
	code, _, stderr := rsbxTestRunCLI(t, "-config", configPath, "-no-mount")
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if want := "rsbx: " + configPath + ": line 1: expected key = value\n"; stderr != want {
		t.Fatalf("stderr = %q, want %q", stderr, want)
	}
}

func TestRunCLIUnreadableConfig__NamesPathAndCause(t *testing.T) {
	dir := t.TempDir()
	code, _, stderr := rsbxTestRunCLI(t, "-config", dir, "-no-mount")
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.HasPrefix(stderr, "rsbx: "+dir+": ") {
		t.Fatalf("stderr does not name the configuration path: %q", stderr)
	}
	if !strings.Contains(stderr, "is a directory") {
		t.Fatalf("stderr does not name the read failure: %q", stderr)
	}
}

// A local entry is executed on this machine, so a relative name would be
// resolved by whichever daemon-side directory the session happens to start in.
func TestRunCLIRelativeLocalEntry__RefusesThePlan(t *testing.T) {
	configPath := rsbxTestWriteConfig(t, `[local]
allow = ["/bin/true"]
entry = "relative/sh"
`)
	code, _, stderr := rsbxTestRunCLI(t, "-config", configPath, "-no-mount")
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(stderr, `local.entry must be an absolute path: "relative/sh"`) {
		t.Fatalf("stderr does not explain the entry: %q", stderr)
	}
}

// The daemon is probed before anything is mounted, so a transport failure is
// reported as such instead of surfacing later as an empty sandbox.
func TestRunCLIUnreachableDaemon__ReportsEndpointAndExitsOne(t *testing.T) {
	rsbxTestInstallHelpers(t)
	configPath, socket, _ := rsbxTestPlanConfig(t)
	code, _, stderr := rsbxTestRunCLI(t, "-config", configPath)
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(stderr, "daemon unreachable ("+socket+"): ") {
		t.Fatalf("stderr does not name the endpoint: %q", stderr)
	}
	if strings.Contains(stderr, "session cleanup") {
		t.Fatalf("a clean probe failure reported a cleanup fault: %q", stderr)
	}
}

// Without a configuration argument the default lives under the user's home.
// Guessing a different location would hide the real one from the user.
func TestRunCLIWithoutHome__RefusesToGuessConfigurationPath(t *testing.T) {
	old, had := os.LookupEnv("HOME")
	if err := os.Unsetenv("HOME"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			os.Setenv("HOME", old)
		}
	})
	code, _, stderr := rsbxTestRunCLI(t)
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(stderr, "HOME") {
		t.Fatalf("refusal does not name the missing home directory: %q", stderr)
	}
}

// rsbxTestServeDaemon stands up the real daemon-side filesystem server on a
// socket, so the session can reach a daemon without FUSE or a second process.
func rsbxTestServeDaemon(t *testing.T, socket string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &daemon.Server{}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go server.ServeConn(conn)
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		<-stopped
	})
}

// Startup diagnostics are user-facing warnings about a plan that would fail
// deep inside the sandbox. They may only be printed once the daemon has
// answered, so a transport failure is never hidden behind them.
func TestRunCLIDaemonAnswered__PrintsStartupWarningBeforeMount(t *testing.T) {
	rsbxTestInstallHelpers(t)
	configPath, socket := rsbxTestDaemonConfig(t)
	rsbxTestServeDaemon(t, socket)
	code, _, stderr := rsbxTestRunCLI(t, "-config", configPath)
	if code != 1 {
		t.Fatalf("exit = %d, want 1: %s", code, stderr)
	}
	warning := "rsbx: no command shell is in local.allow:"
	failure := "rsbx: allocate session: sandbox mount/cache base directories must be configured"
	if !strings.Contains(stderr, warning) {
		t.Fatalf("stderr is missing the startup warning: %q", stderr)
	}
	if !strings.Contains(stderr, failure) {
		t.Fatalf("stderr is missing the mount refusal: %q", stderr)
	}
	if strings.Index(stderr, warning) > strings.Index(stderr, failure) {
		t.Fatalf("startup warning was printed after the failure: %q", stderr)
	}
}

func rsbxTestDaemonConfig(t *testing.T) (path, socket string) {
	t.Helper()
	// Unix socket paths are limited to 108 bytes, so the socket gets a short
	// directory instead of the test-name-derived temp directory.
	dir, err := os.MkdirTemp("", "rsbxsock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket = filepath.Join(dir, "d.sock")
	body := fmt.Sprintf(`[daemon]
transport = "unix"
socket = %q

[local]
allow = ["/bin/true"]
entry = "/bin/true"

[sandbox]
mount = ""
cache = ""
unshare_user = false
`, socket)
	return rsbxTestWriteConfig(t, body), socket
}

// rsbxTestSilentDaemon accepts one connection and never answers, so the
// session stays blocked in its daemon probe until it is released. It reports
// the accepted connection and the closed one separately.
func rsbxTestSilentDaemon(t *testing.T, socket string) (<-chan struct{}, <-chan struct{}) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	connected := make(chan struct{})
	released := make(chan struct{})
	var mu sync.Mutex
	var conn net.Conn
	go func() {
		defer close(released)
		c, err := listener.Accept()
		if err != nil {
			return
		}
		mu.Lock()
		conn = c
		mu.Unlock()
		close(connected)
		// The client writes its request, then closes the connection as part of
		// the interruption; draining it observes exactly that release.
		io.Copy(io.Discard, c)
		c.Close()
	}()
	t.Cleanup(func() {
		listener.Close()
		// Closing the listener does not release an accepted connection, so a
		// test that failed before the session released it would otherwise block
		// here forever and never restore the global CLI state.
		mu.Lock()
		c := conn
		mu.Unlock()
		if c != nil {
			c.Close()
		}
		select {
		case <-released:
		case <-time.After(2 * time.Second):
			t.Errorf("accepting daemon did not release the connection")
		}
	})
	return connected, released
}

// TestRunCLICancelHelper is the subprocess entry for the interrupted-probe
// test. runCLI installs process-wide signal handling and owns the daemon
// connection. The child publishes its return code on the report pipe (fd 3) as
// one terminated line, then waits for the parent on stdin, so the parent
// observes the connection while the process that owns it is still alive: a
// return code alone cannot show whether the CLI closed the connection before
// exiting.
func TestRunCLICancelHelper(t *testing.T) {
	configPath := os.Getenv("RSBX_TEST_CLI_CANCEL_CONFIG")
	if configPath == "" {
		return
	}
	os.Args = []string{"rsbx", "-config", configPath}
	code := runCLI()
	// Publish the whole result as one line: a reader that sees a partial write
	// keeps waiting for the terminator instead of taking it for a return code.
	report := os.NewFile(3, "return-code")
	if report == nil {
		fmt.Fprintln(os.Stderr, "cancel helper has no report pipe")
		os.Exit(2)
	}
	if _, err := fmt.Fprintf(report, "%d\n", code); err != nil {
		report.Close()
		os.Exit(2)
	}
	report.Close()
	// Stay alive until the parent has checked the connection: exiting here
	// would close any leaked descriptor and make the release look correct.
	_, _ = io.Copy(io.Discard, os.Stdin)
	os.Exit(code)
}

// An interrupted session may be waiting on a daemon that stopped answering.
// The signal has to release this session's own connection and report the
// signal status, not block until the daemon answers.
//
// The CLI runs in a child process: the child publishes the return code and then
// waits, so the daemon-side release is checked while the process that owns the
// connection is still alive. A regression that ignores the signal is killed by
// this test's own deadline instead of outliving it.
func TestRunCLIInterruptedWhileProbing__ReleasesConnectionAndReportsSignal(t *testing.T) {
	rsbxTestInstallHelpers(t)
	configPath, socket := rsbxTestDaemonConfig(t)
	connected, released := rsbxTestSilentDaemon(t, socket)

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	codeR, codeW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		codeR.Close()
		codeW.Close()
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestRunCLICancelHelper$")
	cmd.Env = append(os.Environ(), "RSBX_TEST_CLI_CANCEL_CONFIG="+configPath)
	cmd.Stdin = stdinR
	cmd.ExtraFiles = []*os.File{codeW}
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	outputText := func() string { return stdout.String() + stderr.String() }
	if err := cmd.Start(); err != nil {
		stdinR.Close()
		stdinW.Close()
		codeR.Close()
		codeW.Close()
		t.Fatal(err)
	}
	stdinR.Close()
	codeW.Close()

	// Cmd.Wait joins the goroutines that copy stdout and stderr, so the output
	// may only be inspected after it returns. reap bounds that wait, killing a
	// child that ignores the parent's release, and every path closes stdin.
	var (
		waitOnce sync.Once
		waitErr  error
		waitDone = make(chan struct{})
	)
	startWait := func() {
		waitOnce.Do(func() {
			go func() {
				waitErr = cmd.Wait()
				close(waitDone)
			}()
		})
	}
	reap := func() {
		startWait()
		select {
		case <-waitDone:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-waitDone
		}
	}
	t.Cleanup(func() {
		_ = stdinW.Close()
		_ = cmd.Process.Kill()
		reap()
		codeR.Close()
	})

	select {
	case <-connected:
	case <-time.After(10 * time.Second):
		t.Fatal("runCLI never reached the daemon probe")
	}
	// The interrupt arrives after the daemon accepted this session's
	// connection, so runCLI has already registered its signal handler.
	if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}

	// The child publishes the code as a terminated line on the report pipe and
	// then keeps holding the connection; read exactly that message.
	type report struct {
		code string
		err  error
	}
	reports := make(chan report, 1)
	go func() {
		line, err := bufio.NewReader(codeR).ReadString('\n')
		reports <- report{code: strings.TrimSuffix(line, "\n"), err: err}
	}()
	var code string
	select {
	case r := <-reports:
		if r.err != nil {
			reap()
			t.Fatalf("runCLI did not publish a return code: %v", r.err)
		}
		code = r.code
	case <-time.After(10 * time.Second):
		reap()
		t.Fatalf("runCLI did not return after SIGINT; output %q", outputText())
	}
	if _, err := strconv.Atoi(code); err != nil {
		t.Fatalf("published return code = %q, want a decimal status", code)
	}
	if want := fmt.Sprint(128 + int(syscall.SIGINT)); code != want {
		t.Fatalf("runCLI returned %q, want %s", code, want)
	}
	if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("child exited before the connection release could be observed: %v", err)
	}
	select {
	case <-released:
	case <-time.After(2 * time.Second):
		reap()
		t.Fatalf("runCLI returned %q while still holding the daemon connection", code)
	}

	// Release the child and collect its whole result: the copy of stdout and
	// stderr only completes inside Cmd.Wait.
	if err := stdinW.Close(); err != nil {
		t.Fatal(err)
	}
	startWait()
	select {
	case <-waitDone:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		<-waitDone
		t.Fatalf("cancel helper did not exit after the parent released it; output %q", outputText())
	}
	if s := outputText(); s != "" {
		t.Fatalf("interrupted probe reported a fault: %q", s)
	}
	if waitErr == nil {
		t.Fatalf("cancel helper exited 0, want status %d", 128+int(syscall.SIGINT))
	}
	status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ok {
		t.Fatalf("process state = %T, want a wait status", cmd.ProcessState.Sys())
	}
	if status.Signaled() {
		t.Fatalf("runCLI died from %v instead of handling SIGINT", status.Signal())
	}
	if want := 128 + int(syscall.SIGINT); status.ExitStatus() != want {
		t.Fatalf("exit = %d, want %d", status.ExitStatus(), want)
	}
}

// With no configuration argument the session uses the first-run defaults under
// the user's home, including the entry shell that runs on this machine.
func TestRunCLIDefaultConfiguration__LivesUnderHomeDirectory(t *testing.T) {
	rsbxTestInstallHelpers(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	code, stdout, stderr := rsbxTestRunCLI(t, "-no-mount")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr)
	}
	for _, fragment := range []string{
		"mount:       " + filepath.Join(home, ".rsbx", "sandbox") + "\n",
		"daemon:      " + filepath.Join(home, ".rsbx", "daemon.sock") + "\n",
		"user ns:     true\n",
		"local (1):\n  /bin/sh\n",
	} {
		if !strings.Contains(stdout, fragment) {
			t.Fatalf("default plan does not contain %q:\n%s", fragment, stdout)
		}
	}
}
