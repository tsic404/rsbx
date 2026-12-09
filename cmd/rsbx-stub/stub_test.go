package main

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The helper entry is a test-binary subprocess entrypoint. main() converts
// run()'s status into the process exit status, so it can only be observed from
// a child process.
func TestStubMainHelper(t *testing.T) {
	if os.Getenv("RSBX_TEST_STUB_MAIN") == "" {
		return
	}
	if err := os.Unsetenv("RSBX_STUB_SOCKET"); err != nil {
		t.Fatal(err)
	}
	os.Args = []string{"rsbx-stub"}
	main()
}

func TestStubMainWithoutProgram__ExitsWithStatus126(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(executable, "-test.run=^TestStubMainHelper$")
	cmd.Env = append(os.Environ(), "RSBX_TEST_STUB_MAIN=1")
	cmd.Dir = t.TempDir()
	output, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("helper did not exit: %v: %s", err, output)
	}
	if got := exitErr.ExitCode(); got != 126 {
		t.Fatalf("exit = %d, want 126: %s", got, output)
	}
	if want := "rsbx-stub: usage: rsbx-stub PROGRAM [ARG ...]"; !strings.Contains(string(output), want) {
		t.Fatalf("refusal does not show the invocation form: %q", output)
	}
}

// rsbxTestDeadSocket leaves a socket file behind whose listener is gone. A
// stat sees a unix socket, so the failure has to come from connecting, which
// is what a stale session directory looks like.
func rsbxTestDeadSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "rsbxstub")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "session.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	listener.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("%s is not a socket after closing its listener", path)
	}
	return path
}

func TestStubDeadSocketFile__ReportsConnectFailure(t *testing.T) {
	setStubEnv(t, rsbxTestDeadSocket(t), true)
	code, output := runStubWithArgs(t, []string{"rsbx-stub", "/usr/bin/true"})
	if code != 126 {
		t.Fatalf("exit = %d, want 126: %s", code, output)
	}
	if want := "rsbx-stub: connect to daemon: "; !strings.Contains(output, want) {
		t.Fatalf("refusal does not name the connection failure: %q", output)
	}
}

// The request travels as one frame after the socket is validated, so a request
// that cannot fit the frame budget must be refused before the session starts.
func TestStubOversizedRequest__RefusedBeforeDialling(t *testing.T) {
	setStubEnv(t, rsbxTestDeadSocket(t), true)
	code, output := runStubWithArgs(t, []string{"rsbx-stub", "/usr/bin/true", strings.Repeat("x", 2<<20)})
	if code != 126 {
		t.Fatalf("exit = %d, want 126: %s", code, output)
	}
	if want := "rsbx-stub: request too large"; !strings.Contains(output, want) {
		t.Fatalf("refusal does not name the size limit: %q", output)
	}
}

// The installed name decides what to run: as rsbx-stub the first argument is
// the program, while a symlinked invocation name is the program itself.
func TestStubSelectTarget__DispatchesOnInvocationName(t *testing.T) {
	cases := []struct {
		name       string
		args       []string
		wantTarget string
		wantArgv   []string
		wantErr    string
	}{
		{
			name:       "stub forwards program",
			args:       []string{"rsbx-stub", "/bin/true", "-x"},
			wantTarget: "/bin/true",
			wantArgv:   []string{"/bin/true", "-x"},
		},
		{
			name:       "symlinked name is the program",
			args:       []string{"/usr/local/bin/multica", "issue", "list"},
			wantTarget: "/usr/local/bin/multica",
			wantArgv:   []string{"/usr/local/bin/multica", "issue", "list"},
		},
		{
			name:    "stub without program",
			args:    []string{"rsbx-stub"},
			wantErr: "usage: rsbx-stub PROGRAM [ARG ...]",
		},
		{
			name:    "no invocation name",
			args:    nil,
			wantErr: "missing invocation name",
		},
		{
			name:    "empty program",
			args:    []string{"rsbx-stub", ""},
			wantErr: "invalid target",
		},
		{
			name:    "NUL in program",
			args:    []string{"rsbx-stub", "bad\x00name"},
			wantErr: "invalid target",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target, argv, err := selectTarget(tc.args)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("selectTarget(%q) = %q, %q, nil; want error", tc.args, target, argv)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("selectTarget(%q) failed: %v", tc.args, err)
			}
			if target != tc.wantTarget {
				t.Fatalf("target = %q, want %q", target, tc.wantTarget)
			}
			if strings.Join(argv, "\x00") != strings.Join(tc.wantArgv, "\x00") {
				t.Fatalf("argv = %q, want %q", argv, tc.wantArgv)
			}
		})
	}
}

// A relative program containing a separator is resolved once, here: the daemon
// would resolve it against a different working directory.
func TestStubSelectTargetRelativePath__ResolvedToAbsolutePath(t *testing.T) {
	t.Chdir(t.TempDir())
	target, argv, err := selectTarget([]string{"rsbx-stub", "sub/tool", "arg"})
	if err != nil {
		t.Fatal(err)
	}
	want, err := filepath.Abs("sub/tool")
	if err != nil {
		t.Fatal(err)
	}
	if target != want {
		t.Fatalf("target = %q, want %q", target, want)
	}
	if len(argv) != 2 || argv[0] != "sub/tool" || argv[1] != "arg" {
		t.Fatalf("argv = %q, want the caller's arguments unchanged", argv)
	}
}

// The returned argv belongs to the stub: mutating the caller's slice must not
// change the request that is about to be sent.
func TestStubSelectTarget__CopiesArguments(t *testing.T) {
	original := []string{"rsbx-stub", "/bin/true", "arg"}
	_, argv, err := selectTarget(original)
	if err != nil {
		t.Fatal(err)
	}
	original[2] = "mutated"
	if argv[1] != "arg" {
		t.Fatalf("argv aliases the caller's slice: %q", argv)
	}
}

// Without a working directory the request cannot name where to run, and the
// daemon-side default directory would be a guess.
func TestStubDeletedWorkingDirectory__RefusesWithStatus126(t *testing.T) {
	setStubEnv(t, rsbxTestDeadSocket(t), true)
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "rsbxno-wd")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		os.Chdir(oldWD)
		os.RemoveAll(dir)
	})
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Getwd(); err == nil {
		t.Skip("removing the working directory did not make Getwd fail on this system")
	}
	// A relative program path cannot be made absolute without a working
	// directory either.
	if _, _, err := selectTarget([]string{"rsbx-stub", "sub/tool"}); err == nil {
		t.Fatal("selectTarget accepted a relative program without a working directory")
	}
	code, output := runStubWithArgs(t, []string{"rsbx-stub", "/usr/bin/true"})
	if code != 126 {
		t.Fatalf("exit = %d, want 126: %s", code, output)
	}
	if want := "getwd: "; !strings.Contains(output, want) {
		t.Fatalf("refusal does not name the missing working directory: %q", output)
	}
}

// A stale path that is no longer a socket means no session is listening; the
// refusal has to say that instead of attempting a dial that would block.
func TestStubSocketPathIsNotASocket__RefusesWithStatus126(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.sock")
	if err := os.WriteFile(path, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	setStubEnv(t, path, true)
	code, output := runStubWithArgs(t, []string{"rsbx-stub", "/usr/bin/true"})
	if code != 126 {
		t.Fatalf("exit = %d, want 126: %s", code, output)
	}
	if want := "no live sandbox session at " + path + ": not a unix socket"; !strings.Contains(output, want) {
		t.Fatalf("refusal does not name the stale path: %q", output)
	}
}
