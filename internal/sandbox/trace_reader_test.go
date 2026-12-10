//go:build linux && (amd64 || arm64)

package sandbox

import (
	"errors"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// covAAddr exposes the address of a byte slice as the tracee memory reader
// expects it. The caller must keep the slice alive across the traced read.
func covAAddr(b []byte) uint64 {
	return uint64(uintptr(unsafe.Pointer(&b[0])))
}

// covACString places s at a fixed offset inside a large allocation so a traced
// page-chunked read always stays inside mapped memory.
func covACString(t *testing.T, s string) ([]byte, uint64) {
	t.Helper()
	const offset = 8 << 10
	buf := make([]byte, 16<<10)
	copy(buf[offset:], s)
	return buf, covAAddr(buf[offset : offset+len(s)+1])
}

func TestTraceSyscallInfoArgs__ExposeRawRegisterSequence(t *testing.T) {
	info := traceSyscallInfo{Data: [8]uint64{59, 10, 11, 12, 13, 14, 15, 99}}
	if got := info.number(); got != 59 {
		t.Fatalf("syscall number = %d", got)
	}
	want := [6]uint64{10, 11, 12, 13, 14, 15}
	if got := info.args(); got != want {
		t.Fatalf("args = %v, want %v", got, want)
	}
}

func TestReadSyscallInfoUntracedProcess__IsRefused(t *testing.T) {
	// The probe only answers for a stopped, traced child; an arbitrary process
	// (this one included) must be reported as an error, never as a zeroed ABI.
	if _, err := readSyscallInfo(os.Getpid()); err == nil {
		t.Fatal("untraced process produced syscall information")
	}
}

func TestTraceReaderString__ReadsOwnAddressSpace(t *testing.T) {
	buf, addr := covACString(t, "exec-path")
	reader := traceReader{pid: os.Getpid(), remaining: maxExecBytes}
	got, err := reader.string(addr, 64)
	runtime.KeepAlive(buf)
	if err != nil || got != "exec-path" {
		t.Fatalf("string = %q, %v", got, err)
	}
	if _, err := reader.string(0, 64); !errors.Is(err, unix.EFAULT) {
		t.Fatalf("null address = %v", err)
	}
	// A vector without a terminator inside the limit is refused rather than
	// guessing a length.
	short := traceReader{pid: os.Getpid(), remaining: maxExecBytes}
	if _, err := short.string(addr, 3); !errors.Is(err, unix.E2BIG) {
		t.Fatalf("unbounded string = %v", err)
	}
	if _, err := short.string(1, 8); err == nil {
		t.Fatal("unmapped address accepted")
	}
}

func TestTraceReaderVector__ReadsPointerArray(t *testing.T) {
	firstBuf, first := covACString(t, "first")
	secondBuf, second := covACString(t, "second arg")
	pointers := []uint64{first, second, 0}
	pointerBytes := derelictBytes(pointers)
	reader := traceReader{pid: os.Getpid(), remaining: maxExecBytes}
	got, err := reader.vector(covAAddr(pointerBytes))
	runtime.KeepAlive(pointerBytes)
	runtime.KeepAlive(pointers)
	runtime.KeepAlive(firstBuf)
	runtime.KeepAlive(secondBuf)
	if err != nil || !slices.Equal(got, []string{"first", "second arg"}) {
		t.Fatalf("vector = %q, %v", got, err)
	}
	if remainder := reader.remaining; remainder >= maxExecBytes {
		t.Fatalf("vector did not account for read bytes: %d", remainder)
	}
	null := traceReader{pid: os.Getpid(), remaining: maxExecBytes}
	if got, err := null.vector(0); err != nil || got != nil {
		t.Fatalf("null vector = %v, %v", got, err)
	}
	// The pointer array itself is unreadable.
	if _, err := null.vector(1); err == nil {
		t.Fatal("unreadable pointer array accepted")
	}
	// No room for the pointed-to string.
	tight := traceReader{pid: os.Getpid(), remaining: 8}
	if _, err := tight.vector(covAAddr(pointerBytes)); !errors.Is(err, unix.E2BIG) {
		t.Fatalf("vector over the byte budget = %v", err)
	}
}

// derelictBytes reinterprets the uint64 slice as its raw little-endian bytes
// for the traced reader; traceRead copies from the address, so only the
// backing array matters.
func derelictBytes(values []uint64) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(&values[0])), len(values)*8)
}

func TestCaptureInvocation__ReadsExecveImage(t *testing.T) {
	pathBuf, path := covACString(t, "/usr/local/bin/entry")
	argv0, argv0Addr := covACString(t, "argv-zero")
	argv1, argv1Addr := covACString(t, "arg with spaces")
	env0, env0Addr := covACString(t, "PATH=/usr/bin")
	argv := []uint64{argv0Addr, argv1Addr, 0}
	env := []uint64{env0Addr, 0}
	var info traceSyscallInfo
	info.Data = [8]uint64{
		unix.SYS_EXECVE,
		path,
		covAAddr(derelictBytes(argv)),
		covAAddr(derelictBytes(env)),
		0, 0, 0, 0,
	}
	invocation, err := captureInvocation(os.Getpid(), info)
	runtime.KeepAlive(pathBuf)
	runtime.KeepAlive(argv0)
	runtime.KeepAlive(argv1)
	runtime.KeepAlive(env0)
	if err != nil {
		t.Fatal(err)
	}
	if invocation.path != "/usr/local/bin/entry" {
		t.Errorf("path = %q", invocation.path)
	}
	if !slices.Equal(invocation.argv, []string{"argv-zero", "arg with spaces"}) {
		t.Errorf("argv = %q", invocation.argv)
	}
	if !slices.Equal(invocation.env, []string{"PATH=/usr/bin"}) {
		t.Errorf("env = %q", invocation.env)
	}
	if invocation.execveat || invocation.dirfd != unix.AT_FDCWD || invocation.flags != 0 {
		t.Errorf("execve flags = %+v", invocation)
	}
	wantCwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if invocation.cwd != wantCwd {
		t.Errorf("cwd = %q, want %q", invocation.cwd, wantCwd)
	}
}

func TestCaptureInvocationExecveat__UsesEmptyPathFlag(t *testing.T) {
	argv0, argv0Addr := covACString(t, "argv-zero")
	argv := []uint64{argv0Addr, 0}
	env := []uint64{0}
	// AT_FDCWD is negative, so the kernel argument is its sign-extended
	// two's-complement form; convert through a variable to keep the constant
	// from overflowing the unsigned slot.
	dirfdArgument := int64(unix.AT_FDCWD)
	emptyPath, emptyPathAddr := covACString(t, "")
	// execveat arguments are fd, path, argv, envp, flags; an empty path is a
	// pointer to an empty string, not a null pointer.
	var info traceSyscallInfo
	info.Data = [8]uint64{
		unix.SYS_EXECVEAT,
		uint64(dirfdArgument),
		emptyPathAddr,
		covAAddr(derelictBytes(argv)),
		covAAddr(derelictBytes(env)),
		uint64(unix.AT_EMPTY_PATH),
		0, 0,
	}
	invocation, err := captureInvocation(os.Getpid(), info)
	runtime.KeepAlive(emptyPath)
	runtime.KeepAlive(argv0)
	if err != nil {
		t.Fatal(err)
	}
	if !invocation.execveat || invocation.dirfd != unix.AT_FDCWD ||
		invocation.flags != unix.AT_EMPTY_PATH || invocation.path != "" {
		t.Fatalf("execveat image = %+v", invocation)
	}
	if !slices.Equal(invocation.argv, []string{"argv-zero"}) {
		t.Errorf("argv = %q", invocation.argv)
	}
}

func TestCaptureInvocationInvalidImage__IsRefused(t *testing.T) {
	emptyPath, emptyPathAddr := covACString(t, "")
	pathBuf, pathAddr := covACString(t, "/entry")
	argv, argvAddr := covACString(t, "argv-zero")
	env, envAddr := covACString(t, "PATH=/x")
	argvArray := []uint64{argvAddr, 0}
	envArray := []uint64{envAddr, 0}
	validArgv, validEnv := covAAddr(derelictBytes(argvArray)), covAAddr(derelictBytes(envArray))
	cases := []struct {
		name string
		data [8]uint64
		want unix.Errno
	}{
		{"not_an_exec_syscall", [8]uint64{unix.SYS_GETPID}, unix.EINVAL},
		{"execveat_bad_flags", [8]uint64{
			unix.SYS_EXECVEAT,
			0,
			pathAddr,
			validArgv,
			validEnv,
			0x8000,
			0, 0,
		}, unix.EINVAL},
		{"execve_null_path", [8]uint64{unix.SYS_EXECVE, 0, validArgv, validEnv}, unix.EFAULT},
		{"execve_empty_path", [8]uint64{unix.SYS_EXECVE, emptyPathAddr, validArgv, validEnv}, unix.ENOENT},
		{"unreadable_argv", [8]uint64{unix.SYS_EXECVE, pathAddr, 1, validEnv}, unix.EFAULT},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var info traceSyscallInfo
			info.Data = tc.data
			_, err := captureInvocation(os.Getpid(), info)
			runtime.KeepAlive(emptyPath)
			runtime.KeepAlive(pathBuf)
			runtime.KeepAlive(argv)
			runtime.KeepAlive(env)
			if err == nil {
				t.Fatal("invalid exec image accepted")
			}
			if tc.want != 0 && !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

// A tracee whose working directory was removed has no reachable start
// directory, so its exec image is refused instead of being captured with a
// path that names nothing.
func TestCaptureInvocationDeletedWorkingDirectory__IsRefused(t *testing.T) {
	pathBuf, pathAddr := covACString(t, "/entry")
	argv0, argv0Addr := covACString(t, "argv-zero")
	argv := []uint64{argv0Addr, 0}
	env := []uint64{0}
	var info traceSyscallInfo
	info.Data = [8]uint64{
		unix.SYS_EXECVE,
		pathAddr,
		covAAddr(derelictBytes(argv)),
		covAAddr(derelictBytes(env)),
		0, 0, 0, 0,
	}
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	_, invokeErr := captureInvocation(os.Getpid(), info)
	if err := os.Chdir(old); err != nil {
		t.Fatal(err)
	}
	runtime.KeepAlive(pathBuf)
	runtime.KeepAlive(argv0)
	if !errors.Is(invokeErr, unix.ENOENT) {
		t.Fatalf("deleted working directory = %v", invokeErr)
	}
}

func TestExecMemoryAddresses__FollowRelocation(t *testing.T) {
	argv := []string{"argv-zero", "second"}
	env := []string{"PATH=/x"}
	memory, err := newExecMemory("/entry", argv, env)
	if err != nil {
		t.Fatal(err)
	}
	memory.relocate(0x1000, argv, env)
	if got := memory.pathAddr(); got != 0x1000 {
		t.Errorf("path address = %#x", got)
	}
	if got, want := memory.emptyAddr(), uint64(0x1000+maxExecPath); got != want {
		t.Errorf("empty path address = %#x, want %#x", got, want)
	}
	if got, want := memory.argvAddr(), uint64(0x1000+maxExecPath+8); got != want {
		t.Errorf("argv address = %#x, want %#x", got, want)
	}
	if got, want := memory.envAddr(), memory.argvAddr()+uint64(len(argv)+1)*8; got != want {
		t.Errorf("env address = %#x, want %#x", got, want)
	}
}

func TestNewExecMemoryLimits__AreEnforced(t *testing.T) {
	if _, err := newExecMemory(strings.Repeat("p", maxExecPath), nil, nil); !errors.Is(err, unix.ENAMETOOLONG) {
		t.Fatalf("oversized path = %v", err)
	}
	huge := strings.Repeat("x", maxExecBytes+maxExecPath+64)
	if _, err := newExecMemory("/entry", []string{huge}, nil); !errors.Is(err, unix.E2BIG) {
		t.Fatalf("oversized vectors = %v", err)
	}
}

func TestExecMemoryRetarget__WritesPathIntoStoppedImage(t *testing.T) {
	image := make([]byte, maxExecPath)
	image[0] = 's'
	memory, err := newExecMemory("/entry", []string{"argv-zero"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	memory.base = covAAddr(image)
	if err := memory.retarget(os.Getpid(), "/new/path"); err != nil {
		t.Fatal(err)
	}
	runtime.KeepAlive(image)
	if got := string(image[:len("/new/path")]); got != "/new/path" {
		t.Fatalf("retargeted path = %q", got)
	}
	if image[len("/new/path")] != 0 {
		t.Fatal("retargeted path is not NUL-terminated")
	}
	if err := memory.retarget(os.Getpid(), strings.Repeat("x", maxExecPath)); !errors.Is(err, unix.ENAMETOOLONG) {
		t.Fatalf("oversized retarget = %v", err)
	}
}

func covAStatLine(t *testing.T, mutate func([]string)) []byte {
	t.Helper()
	fields := []string{"42 (entry) S"}
	for i := 3; i <= 51; i++ {
		fields = append(fields, "0")
	}
	// Fields at indexes 45..48 hold arg_start, arg_end, env_start, env_end.
	fields[45], fields[46], fields[47], fields[48] = "1000", "1100", "2000", "2100"
	if mutate != nil {
		mutate(fields)
	}
	return []byte(strings.Join(fields, " "))
}

func TestImageBoundsMalformedStat__IsRejected(t *testing.T) {
	if _, err := imageBounds([]byte("no comm terminator")); err == nil {
		t.Fatal("stat without a command terminator accepted")
	}
	if _, err := imageBounds([]byte("42 (entry) S 1 2 3")); err == nil {
		t.Fatal("short stat accepted")
	}
	for _, tc := range []struct {
		name   string
		mutate func([]string)
	}{
		{"non_numeric_bound", func(fields []string) { fields[46] = "not-a-number" }},
		{"reversed_argument_range", func(fields []string) { fields[45], fields[46] = "1100", "1000" }},
		{"reversed_environment_range", func(fields []string) { fields[47], fields[48] = "2100", "2000" }},
		{"oversized_committed_range", func(fields []string) {
			fields[45], fields[46] = "0", "5242880"
			fields[47], fields[48] = "5242880", "10485760"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := imageBounds(covAStatLine(t, tc.mutate)); err == nil {
				t.Fatal("malformed stat accepted")
			}
		})
	}
	bounds, err := imageBounds(covAStatLine(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if bounds != [4]uint64{1000, 1100, 2000, 2100} {
		t.Fatalf("bounds = %v", bounds)
	}
}

func TestCommittedVectors__MatchThisProcessImage(t *testing.T) {
	argv, env, err := committedVectors(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(argv, os.Args) {
		t.Fatalf("committed argv = %q, want %q", argv, os.Args)
	}
	if len(env) == 0 {
		t.Fatal("committed environment is empty")
	}
	foundPath := false
	for _, entry := range env {
		if strings.HasPrefix(entry, "PATH=") {
			foundPath = true
		}
	}
	if !foundPath {
		t.Fatalf("committed environment has no PATH entry: %q", env)
	}
	if _, _, err := committedVectors(1 << 30); err == nil {
		t.Fatal("missing process accepted")
	}
}

func TestThreadGroupID__ResolvesProcessLeader(t *testing.T) {
	group, err := threadGroupID(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if group != os.Getpid() {
		t.Fatalf("thread group = %d, want %d", group, os.Getpid())
	}
	if _, err := threadGroupID(1 << 30); err == nil {
		t.Fatal("missing process accepted")
	}
}

// A write into a process that is not stopped for this supervisor is refused,
// which is the boundary traceWrite must never cross.
func TestTraceWriteUntracedProcess__IsRefused(t *testing.T) {
	buf := []byte("abcd")
	if err := traceWrite(os.Getpid()+0x40000000, covAAddr(buf), []byte("x")); err == nil {
		t.Fatal("write into an untraced process accepted")
	}
	if err := traceWrite(os.Getpid(), 0, nil); err != nil {
		t.Fatalf("empty write = %v", err)
	}
	if err := traceRead(os.Getpid(), 0, nil); err != nil {
		t.Fatalf("empty read = %v", err)
	}
}
