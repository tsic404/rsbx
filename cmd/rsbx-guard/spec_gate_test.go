//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"rsbx/internal/sandbox"
)

// The helper entry is a test-binary subprocess entrypoint. main() installs
// privileges and exits, so it can only be observed from a child process.
func TestGuardMainHelper(t *testing.T) {
	mode := os.Getenv("RSBX_TEST_GUARD_MAIN")
	if mode == "" {
		return
	}
	switch mode {
	case "bad-argv":
		os.Args = []string{"/bin/rsbx-guard"}
	case "unsealed-spec", "bad-gate", "released":
		os.Args = []string{"/bin/rsbx-guard", "-rsbx-guard-spec-fd", "3", "-rsbx-guard-gate-fd", "4"}
	default:
		t.Fatalf("unknown helper mode %q", mode)
	}
	main()
}

func rsbxTestGuardHelper(t *testing.T, mode string, extraFiles ...*os.File) (int, string) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestGuardMainHelper$")
	cmd.Env = append(os.Environ(), "RSBX_TEST_GUARD_MAIN="+mode)
	cmd.ExtraFiles = extraFiles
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

// The guard protects the entry program, so an invocation that does not name
// the sealed spec and release gate must not reach any privilege change.
func TestGuardMainWithoutPrivateArgv__RefusesWithStatus126(t *testing.T) {
	code, output := rsbxTestGuardHelper(t, "bad-argv")
	if code != 126 {
		t.Fatalf("exit = %d, want 126: %s", code, output)
	}
	if want := "rsbx-guard: expected -rsbx-guard-spec-fd 3 -rsbx-guard-gate-fd 4"; !strings.Contains(output, want) {
		t.Fatalf("refusal does not show the required arguments: %q", output)
	}
}

// A spec the supervisor did not seal could be rewritten between validation
// and exec, so an unsealed descriptor refuses before the target is considered.
func TestGuardMainUnsealedSpec__RefusesWithStatus127(t *testing.T) {
	spec, err := os.CreateTemp(t.TempDir(), "spec")
	if err != nil {
		t.Fatal(err)
	}
	defer spec.Close()
	if _, err := spec.WriteString(`{}`); err != nil {
		t.Fatal(err)
	}
	if _, err := spec.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	code, output := rsbxTestGuardHelper(t, "unsealed-spec", spec)
	if code != 127 {
		t.Fatalf("exit = %d, want 127: %s", code, output)
	}
	if !strings.Contains(output, "seal") {
		t.Fatalf("refusal does not name the missing seals: %q", output)
	}
}

// The supervisor writes exactly one release byte. Any other gate content is a
// protocol fault and must not be read as permission to exec.
func TestGuardMainMalformedGate__RefusesWithStatus126(t *testing.T) {
	body, err := json.Marshal(sandbox.GuardSpec{
		Target:    "/bin/true",
		Argv:      []string{"/bin/true"},
		ExecPaths: []string{"/tmp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	spec := rsbxTestSealedSpec(t, string(body))
	gateR, gateW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer gateR.Close()
	if _, err := gateW.WriteString("0"); err != nil {
		t.Fatal(err)
	}
	gateW.Close()

	code, output := rsbxTestGuardHelper(t, "bad-gate", spec, gateR)
	if code != 126 {
		t.Fatalf("exit = %d, want 126: %s", code, output)
	}
	if want := `guard launch gate must contain exactly byte '1', got "0"`; !strings.Contains(output, want) {
		t.Fatalf("refusal does not show the gate content: %q", output)
	}
}

// rsbxTestSealedSpec mirrors the supervisor: a sealed anonymous file whose
// content is the guard spec.
func rsbxTestSealedSpec(t *testing.T, body string) *os.File {
	t.Helper()
	fd, err := unix.MemfdCreate("rsbx-guard-spec", unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Skipf("memfd is unavailable: %v", err)
	}
	file := os.NewFile(uintptr(fd), "rsbx-guard-spec")
	if file == nil {
		unix.Close(fd)
		t.Fatal("memfd did not become a file")
	}
	t.Cleanup(func() { file.Close() })
	if _, err := file.WriteString(body); err != nil {
		t.Fatal(err)
	}
	seals := unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
	if _, err := unix.FcntlInt(uintptr(file.Fd()), unix.F_ADD_SEALS, seals); err != nil {
		t.Fatalf("seal guard spec: %v", err)
	}
	if _, err := file.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	return file
}

// With a sealed spec and the release byte the guard applies its restrictions
// and then either execs the named target or refuses because it cannot. It must
// never fall through: a guard that exits 0 or runs something else would leave
// the entry program unconstrained.
func TestGuardMainReleasedGate__AppliesRestrictionsThenRefusesMissingTarget(t *testing.T) {
	target := filepath.Join(t.TempDir(), "missing-target")
	body, err := json.Marshal(sandbox.GuardSpec{
		Target:    target,
		Argv:      []string{"missing-target"},
		ExecPaths: []string{"/tmp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	spec := rsbxTestSealedSpec(t, string(body))
	gateR, gateW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer gateR.Close()
	if _, err := gateW.WriteString("1"); err != nil {
		t.Fatal(err)
	}
	gateW.Close()

	code, output := rsbxTestGuardHelper(t, "released", spec, gateR)
	if !strings.HasPrefix(output, "rsbx-guard: ") {
		t.Fatalf("guard did not report its refusal: %q", output)
	}
	switch code {
	case 126:
		// A privilege step was unavailable in this environment, which is a
		// refusal before the target is reached.
	case 127:
		if want := "exec " + target + ": "; !strings.Contains(output, want) {
			t.Fatalf("guard did not name the missing target: %q", output)
		}
	default:
		t.Fatalf("exit = %d, want a refusal status 126 or 127: %s", code, output)
	}
}
