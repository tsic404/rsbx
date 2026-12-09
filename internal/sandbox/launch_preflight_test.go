//go:build linux

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"rsbx/internal/policy"
	"rsbx/internal/rpc"
)

// covASpec is the smallest document readLaunchSpec accepts: it carries every
// part of the pinned launch contract.
func covASpec() *launchSpec {
	return &launchSpec{
		Mount:        "/mnt/sandbox",
		RootFD:       rootFD,
		AssetDirFD:   assetDirFD,
		Target:       "/bin/sh",
		Argv:         []string{"/bin/sh", "-c", "true"},
		ExecPaths:    []string{"/bin/sh"},
		LocalAllow:   []string{"/bin/sh"},
		NamespaceIDs: map[string]string{"mnt": "mnt:[1]", "pid": "pid:[2]", "ipc": "ipc:[3]", "uts": "uts:[4]", "net": "net:[5]", "user": "user:[6]"},
		Assets:       []execAsset{{Path: TrampolinePath, Name: "rsbx-tramp", Kind: "gateway", Digest: "aa"}},
	}
}

// covAReadSpec drives readLaunchSpec over a real file, the way runLauncher
// consumes the sealed payload.
func covAReadSpec(t *testing.T, body []byte) (*launchSpec, error) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "spec-")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(body); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	return readLaunchSpec(f)
}

// covADocument starts from a spec the launcher accepts and mutates the wire
// document, which lets a case omit a field the Go encoder would refuse to
// produce at all.
func covADocument(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	body, err := json.Marshal(covASpec())
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	mutate(doc)
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestReadLaunchSpecIncompleteContract__IsRejected(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"relative_mount", func(d map[string]any) { d["mount"] = "mnt/sandbox" }},
		{"empty_mount", func(d map[string]any) { d["mount"] = "" }},
		{"empty_target", func(d map[string]any) { d["target"] = "" }},
		{"empty_argv", func(d map[string]any) { d["argv"] = []any{} }},
		{"empty_exec_paths", func(d map[string]any) { d["exec_paths"] = []any{} }},
		{"empty_local_allow", func(d map[string]any) { d["local_allow"] = []any{} }},
		{"wrong_root_fd", func(d map[string]any) { d["root_fd"] = 9 }},
		{"wrong_asset_fd", func(d map[string]any) { d["asset_dir_fd"] = 9 }},
		{"short_namespace_ids", func(d map[string]any) { d["namespace_ids"] = map[string]any{"mnt": "mnt:[1]"} }},
		{"no_assets", func(d map[string]any) { d["assets"] = []any{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := covADocument(t, tc.mutate)
			if got, err := covAReadSpec(t, body); err == nil {
				t.Fatalf("incomplete spec accepted: %+v", got)
			}
		})
	}
}

func TestReadLaunchSpecMalformedDocument__IsRejected(t *testing.T) {
	for _, body := range [][]byte{
		nil,
		[]byte("{"),
		[]byte("null"),
		[]byte(`{"mount":"/mnt","target":"/bin/sh","argv":["/bin/sh"],"exec_paths":["/bin/sh"],"local_allow":["/bin/sh"],"root_fd":4,"asset_dir_fd":5,"namespace_ids":{},"assets":[{"path":"/x"}]}`),
	} {
		if _, err := covAReadSpec(t, body); err == nil {
			t.Fatalf("malformed document accepted: %q", body)
		}
	}
}

func TestReadLaunchSpecOversized__IsRejectedNotTruncated(t *testing.T) {
	// One byte over the bound must fail; a truncated document would parse as
	// a prefix and silently lose policy.
	body := make([]byte, maxSpecSize+1)
	for i := range body {
		body[i] = ' '
	}
	body[0] = '{'
	if _, err := covAReadSpec(t, body); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized spec error = %v", err)
	}
}

func TestReadLaunchSpecReadFailure__IsReported(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "closed-")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := readLaunchSpec(f); err == nil || !strings.Contains(err.Error(), "read spec") {
		t.Fatalf("closed descriptor error = %v", err)
	}
}

func TestReadLaunchSpecCompleteContract__IsAccepted(t *testing.T) {
	want := covASpec()
	body, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := covAReadSpec(t, body)
	if err != nil {
		t.Fatal(err)
	}
	if got.Mount != want.Mount || got.Target != want.Target ||
		got.RootFD != rootFD || got.AssetDirFD != assetDirFD {
		t.Fatalf("round trip changed the contract: %+v", got)
	}
	if len(got.NamespaceIDs) != len(namespaceNames) || len(got.Assets) != 1 {
		t.Fatalf("pinned identities lost: %+v", got)
	}
}

func TestLaunchAttrs__CarriesOnlyCloneTimeNamespaces(t *testing.T) {
	for _, tc := range []struct {
		name        string
		unshareUser bool
	}{
		{"caller network and user namespaces", false},
		{"private user namespace", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attrs := launchAttrs(&launchSpec{UnshareUser: tc.unshareUser, UID: 1234, GID: 5678})
			if attrs.Pdeathsig != syscall.SIGKILL {
				t.Errorf("Pdeathsig = %v, want SIGKILL", attrs.Pdeathsig)
			}
			if attrs.Cloneflags&unix.CLONE_NEWPID == 0 {
				t.Error("clone flags do not create the private PID namespace")
			}
			const later = unix.CLONE_NEWNS | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS
			if attrs.Unshareflags != later {
				t.Errorf("unshare flags = %#x, want %#x", attrs.Unshareflags, later)
			}
			for _, flags := range []uintptr{attrs.Cloneflags, attrs.Unshareflags} {
				if flags&unix.CLONE_NEWNET != 0 {
					t.Errorf("session network namespace became private: %#x", flags)
				}
			}
			if !tc.unshareUser {
				if attrs.Cloneflags&unix.CLONE_NEWUSER != 0 || attrs.UidMappings != nil || attrs.GidMappings != nil {
					t.Errorf("user namespace without unshare_user: %+v", attrs)
				}
				return
			}
			if attrs.Cloneflags&unix.CLONE_NEWUSER == 0 {
				t.Error("unshare_user did not request the user namespace at clone time")
			}
			wantUid := []syscall.SysProcIDMap{{ContainerID: 0, HostID: 1234, Size: 1}}
			wantGid := []syscall.SysProcIDMap{{ContainerID: 0, HostID: 5678, Size: 1}}
			if len(attrs.UidMappings) != 1 || attrs.UidMappings[0] != wantUid[0] {
				t.Errorf("uid mappings = %+v", attrs.UidMappings)
			}
			if len(attrs.GidMappings) != 1 || attrs.GidMappings[0] != wantGid[0] {
				t.Errorf("gid mappings = %+v", attrs.GidMappings)
			}
			if attrs.GidMappingsEnableSetgroups {
				t.Error("setgroups stayed enabled in the user namespace")
			}
		})
	}
}

func TestCaptureNamespaces__RecordsControllerIdentities(t *testing.T) {
	first, err := captureNamespaces()
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != len(namespaceNames) {
		t.Fatalf("captured %d namespaces, want %d", len(first), len(namespaceNames))
	}
	for _, name := range namespaceNames {
		want, err := os.Readlink("/proc/thread-self/ns/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if first[name] != want {
			t.Errorf("%s namespace id = %q, want %q", name, first[name], want)
		}
	}
	second, err := captureNamespaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range namespaceNames {
		if second[name] != first[name] {
			t.Errorf("%s namespace identity changed between captures", name)
		}
	}
}

// verifyNamespaces compares the running process against the controller's
// identities, so an unconfined controller-side call must always refuse: this
// process is not PID 1 of a private namespace.
func TestVerifyNamespacesOutsideLauncher__IsRefused(t *testing.T) {
	spec := covASpec()
	if err := verifyNamespaces(spec); err == nil || !strings.Contains(err.Error(), "not PID 1") {
		t.Fatalf("controller process accepted as launcher: %v", err)
	}
}

func TestPinnedRootWrongDescriptor__IsRejected(t *testing.T) {
	if _, err := pinnedRoot(&launchSpec{RootFD: 9}); err == nil || !strings.Contains(err.Error(), "unexpected root descriptor") {
		t.Fatalf("foreign descriptor accepted: %v", err)
	}
	if got := rootFDPath(); got != fmt.Sprintf("/proc/self/fd/%d", rootFD) {
		t.Fatalf("root descriptor path = %q", got)
	}
}

// verifyRootMount and repinRootFD are callable in-process; their identity
// checks are the ones a replaced mount target must fail.
func TestVerifyRootMountIdentities__AreChecked(t *testing.T) {
	dir := t.TempDir()
	if err := verifyRootMount(filepath.Join(dir, "missing"), &launchSpec{}); err == nil {
		t.Fatal("missing root accepted")
	}
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	if err := verifyRootMount(dir, &launchSpec{RootDev: uint64(st.Dev), RootIno: st.Ino + 1}); err == nil {
		t.Fatal("different inode accepted")
	}
	if err := verifyRootMount(dir, &launchSpec{RootDev: uint64(st.Dev) + 1, RootIno: st.Ino}); err == nil {
		t.Fatal("different device accepted")
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var fst unix.Stat_t
	if err := unix.Stat(file, &fst); err != nil {
		t.Fatal(err)
	}
	if err := verifyRootMount(file, &launchSpec{RootDev: uint64(fst.Dev), RootIno: fst.Ino}); err == nil {
		t.Fatal("regular file accepted as the sandbox root")
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(dir, &fs); err != nil {
		t.Fatal(err)
	}
	if uint64(fs.Type) == unix.FUSE_SUPER_MAGIC {
		t.Skip("scratch directory is already a FUSE mount")
	}
	if err := verifyRootMount(dir, &launchSpec{RootDev: uint64(st.Dev), RootIno: st.Ino}); err == nil ||
		!strings.Contains(err.Error(), "prepared FUSE mount") {
		t.Fatalf("non-FUSE root accepted: %v", err)
	}
}

func TestRepinRootFDMismatch__IsRefused(t *testing.T) {
	dir := t.TempDir()
	if err := repinRootFD(filepath.Join(dir, "missing"), &launchSpec{}); err == nil {
		t.Fatal("missing child root accepted")
	}
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	spec := &launchSpec{RootDev: uint64(st.Dev), RootIno: st.Ino + 1}
	if err := repinRootFD(dir, spec); err == nil || !strings.Contains(err.Error(), "different identity") {
		t.Fatalf("mismatched child root accepted: %v", err)
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(dir, &fs); err != nil {
		t.Fatal(err)
	}
	if uint64(fs.Type) == unix.FUSE_SUPER_MAGIC {
		t.Skip("scratch directory is already a FUSE mount")
	}
	matching := &launchSpec{RootDev: uint64(st.Dev), RootIno: st.Ino}
	if err := repinRootFD(dir, matching); err == nil ||
		!strings.Contains(err.Error(), "prepared FUSE mount") {
		t.Fatalf("non-FUSE child root accepted: %v", err)
	}
}

func TestVerifyAssetDirIdentity__IsChecked(t *testing.T) {
	dir := t.TempDir()
	pinned, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer pinned.Close()
	spec := &launchSpec{AssetDirFD: int(pinned.Fd()), HelperDir: dir}
	if err := verifyAssetDir(spec); err != nil {
		t.Fatalf("controller's own helper directory rejected: %v", err)
	}
	if err := verifyAssetDir(&launchSpec{AssetDirFD: -1, HelperDir: dir}); err == nil {
		t.Fatal("invalid pinned descriptor accepted")
	}
	if err := verifyAssetDir(&launchSpec{AssetDirFD: int(pinned.Fd()), HelperDir: filepath.Join(dir, "missing")}); err == nil {
		t.Fatal("missing helper directory accepted")
	}
	other := t.TempDir()
	if err := verifyAssetDir(&launchSpec{AssetDirFD: int(pinned.Fd()), HelperDir: other}); err == nil {
		t.Fatal("different helper directory accepted as the pinned one")
	}
}

func TestRepinAssetDirFDIdentity__IsChecked(t *testing.T) {
	dir := t.TempDir()
	pinned, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer pinned.Close()
	if err := repinAssetDirFD(dir, &launchSpec{AssetDirFD: -1}); err == nil {
		t.Fatal("invalid pinned descriptor accepted")
	}
	if err := repinAssetDirFD(filepath.Join(dir, "missing"), &launchSpec{AssetDirFD: int(pinned.Fd())}); err == nil {
		t.Fatal("missing helper target accepted")
	}
	other := t.TempDir()
	if err := repinAssetDirFD(other, &launchSpec{AssetDirFD: int(pinned.Fd())}); err == nil ||
		!strings.Contains(err.Error(), "different identity") {
		t.Fatalf("different helper target accepted: %v", err)
	}
	// The matching case replaces the pinned descriptor with a fresh handle to
	// the same directory.
	if err := repinAssetDirFD(dir, &launchSpec{AssetDirFD: int(pinned.Fd())}); err != nil {
		t.Fatalf("verified helper directory refused: %v", err)
	}
}

func TestMakeDir__CreatesNestedDirectoryAndRefusesFilePrefix(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "a", "b", "c")
	if err := makeDir(target); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(target)
	if err != nil || !fi.IsDir() {
		t.Fatalf("directory not created: %v %v", fi, err)
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := makeDir(filepath.Join(file, "child")); err == nil || !strings.Contains(err.Error(), "create") {
		t.Fatalf("file prefix accepted as a directory: %v", err)
	}
}

func TestExitCode__MapsWaitStatus(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status unix.WaitStatus
		want   int
	}{
		{"exited_zero", unix.WaitStatus(0), 0},
		{"exited_three", unix.WaitStatus(3) << 8, 3},
		{"signaled_term", unix.WaitStatus(syscall.SIGTERM), 128 + int(syscall.SIGTERM)},
		{"signaled_segv", unix.WaitStatus(syscall.SIGSEGV) | 0x80, 128 + int(syscall.SIGSEGV)},
		{"stopped", unix.WaitStatus(0x7f), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := exitCode(tc.status); got != tc.want {
				t.Fatalf("exitCode(%#x) = %d, want %d", uint32(tc.status), got, tc.want)
			}
		})
	}
}

func TestIsTerminal__DetectsTerminalDescriptors(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if isTerminal(int(r.Fd())) {
		t.Error("pipe read end treated as a terminal")
	}
	devNull, err := os.OpenFile(os.DevNull, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	if isTerminal(int(devNull.Fd())) {
		t.Error("/dev/null treated as a terminal")
	}
}

// A pseudo-terminal master is a terminal for the same ioctl the session's
// terminal management uses. This needs the device, so it is an integration
// test and stays out of the unit coverage run.
func TestIsTerminalOnPseudoTerminal__RecognizesTerminalDevice(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a real pseudo-terminal is not a unit test")
	}
	pty, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal device: %v", err)
	}
	defer unix.Close(pty)
	if err := unix.IoctlSetPointerInt(pty, unix.TIOCSPTLCK, 0); err != nil {
		t.Skipf("cannot unlock pseudo-terminal: %v", err)
	}
	if !isTerminal(pty) {
		t.Error("pseudo-terminal master not recognized as a terminal")
	}
}

func TestSealDescriptors__MarksInheritedDescriptors(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "fd-")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fd := int(f.Fd())
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, 0); err != nil {
		t.Fatal(err)
	}
	if err := sealDescriptors(); err != nil {
		t.Fatal(err)
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil {
		t.Fatal(err)
	}
	if flags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("descriptor %d still inherits across exec", fd)
	}
}

func TestSealDescriptorsStandardMemoryDescriptor__IsRefused(t *testing.T) {
	mem, err := os.Open("/proc/self/mem")
	if err != nil {
		t.Skipf("cannot open process memory: %v", err)
	}
	defer mem.Close()
	saved, err := unix.Dup(0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(saved)
	if err := unix.Dup2(int(mem.Fd()), 0); err != nil {
		t.Fatal(err)
	}
	defer unix.Dup2(saved, 0)
	if err := sealDescriptors(); err == nil || !strings.Contains(err.Error(), "process memory") {
		t.Fatalf("memory descriptor on stdin accepted: %v", err)
	}
}

func TestResolveProgram__SearchesOnlyRequestedPath(t *testing.T) {
	dir := t.TempDir()
	executable := filepath.Join(dir, "tool")
	if err := os.WriteFile(executable, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}

	got, err := resolveProgram("tool", []string{"HOME=/x", "PATH=/nonexistent:" + dir})
	if err != nil || got != executable {
		t.Fatalf("resolved = %q, %v; want %q", got, err, executable)
	}
	if _, err := resolveProgram("tool", []string{"HOME=/x"}); err == nil || !strings.Contains(err.Error(), "no PATH") {
		t.Fatalf("missing PATH accepted: %v", err)
	}
	if _, err := resolveProgram("plain", []string{"PATH=" + dir}); err == nil ||
		!strings.Contains(err.Error(), "not a regular executable file") {
		t.Fatalf("non-executable candidate accepted: %v", err)
	}
	if _, err := resolveProgram("sub", []string{"PATH=" + dir}); err == nil {
		t.Fatal("directory candidate accepted")
	}
	if _, err := resolveProgram("missing", []string{"PATH=" + dir}); err == nil {
		t.Fatal("missing program accepted")
	}
	// An empty PATH component names the working directory, and it must be
	// resolved to an absolute path.
	t.Chdir(dir)
	got, err = resolveProgram("empty", []string{"PATH="})
	if err != nil || got != empty {
		t.Fatalf("working-directory resolution = %q, %v; want %q", got, err, empty)
	}
}

func TestTerminatingSignal__ClassifiesForwardedSignals(t *testing.T) {
	for _, sig := range []os.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGHUP} {
		if !terminatingSignal(sig) {
			t.Errorf("%v not treated as terminating", sig)
		}
	}
	for _, sig := range []os.Signal{syscall.SIGWINCH, syscall.SIGUSR1, syscall.SIGCONT, syscall.SIGTSTP} {
		if terminatingSignal(sig) {
			t.Errorf("%v treated as terminating", sig)
		}
	}
}

func TestStartDirWithoutWorkspace__FailsWhenWorkingDirectoryIsGone(t *testing.T) {
	dir := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	plan := &Plan{}
	_, startErr := plan.startDir()
	// Restore before any failure reporting: later tests rely on a live cwd.
	if err := os.Chdir(old); err != nil {
		t.Fatal(err)
	}
	if startErr == nil || !strings.Contains(startErr.Error(), "session start directory") {
		t.Fatalf("start directory from a removed cwd = %v", startErr)
	}
}

// Plan.launch refuses malformed input and a missing mount before it captures
// any asset or creates a helper process.
func TestPlanLaunchPreflight__RefusesBeforeStartingPID1(t *testing.T) {
	plan, dir := testPlan(t, []string{"/bin/sh"}, nil)
	plan.Trampoline = filepath.Join(dir, "rsbx-tramp")
	plan.Guard = filepath.Join(dir, "rsbx-guard")
	plan.Mount = filepath.Join(dir, "missing-mount")
	spec := covASpec()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code, err := plan.launch(ctx, spec); code != 127 || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled launch = %d, %v", code, err)
	}

	empty := *spec
	empty.Target, empty.Argv = "", nil
	if code, err := plan.launch(context.Background(), &empty); code != 127 || err == nil {
		t.Fatalf("targetless launch = %d, %v", code, err)
	}

	if code, err := plan.launch(context.Background(), spec); code != 127 ||
		err == nil || !strings.Contains(err.Error(), "pin sandbox root") {
		t.Fatalf("launch without a mount = %d, %v", code, err)
	}

	// A mount path that does exist reaches the asset capture, which refuses a
	// plan that has no cache location rather than falling back to a host path.
	barren := &Plan{Mount: t.TempDir()}
	if code, err := barren.launch(context.Background(), spec); code != 127 ||
		err == nil || !strings.Contains(err.Error(), "cache") {
		t.Fatalf("launch without cache = %d, %v", code, err)
	}
}

// The launcher has no policy object of its own: script interpreter metadata
// must cross the spec, so the supervisor can start a script with the same
// kernel argv the policy resolved at startup.
func TestPlanLaunchSpecScriptPolicy__CarriesInterpreterChains(t *testing.T) {
	dir := tempDirOutsideTmp(t)
	script := filepath.Join(dir, "script")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	envScript := filepath.Join(dir, "env-script")
	if err := os.WriteFile(envScript, []byte("#!/usr/bin/env sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	pol, err := policy.New([]string{script, envScript})
	if err != nil {
		t.Fatal(err)
	}
	plan := &Plan{
		Cfg:        testCfg(),
		Mount:      filepath.Join(dir, "mount"),
		Cache:      filepath.Join(dir, "cache"),
		Trampoline: filepath.Join(dir, "rsbx-tramp"),
		Exec:       pol,
	}
	broker, err := newBroker(rpc.Target{}, filepath.Join(dir, "broker"))
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Stop()
	spec, err := plan.launchSpec([]string{script}, broker)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Scripts) < 2 {
		t.Fatalf("script interpreter chains not carried: %+v", spec)
	}
	chains := map[string]scriptChain{}
	for _, chain := range spec.Scripts {
		chains[chain.Script] = chain
	}
	direct, ok := chains[script]
	if !ok || direct.Interp == "" || direct.Spelling == "" || direct.Env {
		t.Errorf("direct interpreter chain = %+v (present %v)", direct, ok)
	}
	viaEnv, ok := chains[envScript]
	if !ok || !viaEnv.Env || viaEnv.EnvInterp == "" || len(viaEnv.EnvArgs) == 0 {
		t.Errorf("env interpreter chain = %+v (present %v)", viaEnv, ok)
	}
	if !slices.Contains(spec.LocalAllow, script) || !slices.Contains(spec.LocalAllow, envScript) {
		t.Errorf("local allow lost a script: %v", spec.LocalAllow)
	}
}

// A plan without an executable policy still produces a spec: the launcher is
// told there is nothing local instead of the controller dereferencing a nil
// policy while building it.
func TestPlanLaunchSpecWithoutPolicy__CarriesNoGrants(t *testing.T) {
	dir := tempDirOutsideTmp(t)
	plan := &Plan{
		Cfg:        testCfg(),
		Mount:      filepath.Join(dir, "mount"),
		Cache:      filepath.Join(dir, "cache"),
		Trampoline: filepath.Join(dir, "rsbx-tramp"),
	}
	broker, err := newBroker(rpc.Target{}, filepath.Join(dir, "broker"))
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Stop()
	spec, err := plan.launchSpec([]string{"/bin/sh", "-c", "true"}, broker)
	if err != nil {
		t.Fatal(err)
	}
	if spec.LocalAllow != nil || spec.RuntimePaths != nil || spec.Scripts != nil {
		t.Fatalf("policy-less spec carries grants: %+v", spec)
	}
	if spec.Target != "/bin/sh" || !slices.Equal(spec.Argv, []string{"/bin/sh", "-c", "true"}) {
		t.Fatalf("argv not carried: %+v", spec)
	}
	if !slices.Equal(spec.ExecPaths, []string{GuardPath, TrampolinePath}) {
		t.Fatalf("helper grants = %v", spec.ExecPaths)
	}
	if spec.Cwd == "" {
		t.Fatal("spec carries no start directory")
	}
}

func TestVerifyPrivateProc__RefusesControllerProcfs(t *testing.T) {
	// The controller's /proc is writable process memory, not the session's
	// read-only private mount, so this must always refuse here.
	if err := verifyPrivateProc(); err == nil {
		t.Fatal("controller /proc accepted as the private session procfs")
	}
}

func TestVerifyThreadState__RefusesUnrestrictedThread(t *testing.T) {
	err := verifyThreadState()
	if err == nil {
		t.Fatal("thread without no_new_privs/dumpable restrictions accepted")
	}
	if !strings.Contains(err.Error(), "no_new_privs") && !strings.Contains(err.Error(), "dumpable") {
		t.Fatalf("unexpected refusal cause: %v", err)
	}
}

// A controller that cannot create the launcher's private PID namespace must
// refuse before the entry exists. This is the controller-side start failure,
// not a non-FUSE rejection: the child never runs, so the sentinel is the only
// observable and no namespace or mount is created.
func TestLaunchWithoutPrivilegeToCreatePIDNamespace__RefusesBeforeEntry(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: the controller really attempts a CLONE_NEWPID start")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can create a PID namespace, so the start refusal cannot be produced")
	}
	plan, root := covAAssetPlan(t)
	plan.Mount = filepath.Join(root, "view")
	if err := os.Mkdir(plan.Mount, 0o755); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(root, "entry-ran")
	target := filepath.Join(root, "entry.sh")
	if err := os.WriteFile(target, []byte("#!/bin/sh\ntouch "+sentinel+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	spec := launchEntrySpec(t, plan.Mount, target)
	spec.UnshareUser = false
	code, err := plan.launch(context.Background(), spec)
	if err == nil || !strings.Contains(err.Error(), "start sandbox PID 1") {
		t.Fatalf("launch without namespace privilege = (%d, %v), want the PID 1 start refusal", code, err)
	}
	if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
		t.Fatalf("entry program ran without a namespace: %v", statErr)
	}
}
