//go:build linux

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"rsbx/internal/paths"
)

// An illegal exception (a relative path or a malformed glob) is refused by the
// policy build, so no session is ever established: the workspace stays unset,
// the seed phase is a no-op, and starting the filesystem fails before any
// session directory or mount point is allocated.
func TestExcludeSession__IllegalExceptionStopsEveryPhase(t *testing.T) {
	for _, tc := range []struct {
		name    string
		exclude string
		want    string
	}{
		{
			name:    "relative_exclude_path",
			exclude: "skills",
			want:    `local.exclude_paths: path "skills" is not absolute`,
		},
		{
			name:    "malformed_exclude_glob",
			exclude: "/tasks/[/home",
			want:    `local.exclude_paths: bad pattern "/tasks/[/home"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, cfg := covAPrepareFixture(t)
			cfg.Local.ExcludePaths = []string{tc.exclude}
			if plan, err := Prepare(cfg, dir); err == nil {
				plan.Close()
				t.Fatal("Prepare accepted a plan with an illegal exception")
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("refusal %v does not mention %q", err, tc.want)
			}

			// The plan-level phases below are driven from the same illegal
			// configuration without Prepare, since Prepare rejects it first;
			// a hand-built plan is exactly what the phases see after a
			// Prepare that passed.
			cfg.Sandbox.Mount = filepath.Join(dir, "mount")
			cfg.Sandbox.Cache = filepath.Join(dir, "cache")
			plan := &Plan{Cfg: cfg}
			if err := plan.SetWorkspace(filepath.Join(dir, "remote", "workdir"), ""); err == nil {
				t.Fatal("SetWorkspace froze session paths for an illegal exception")
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("SetWorkspace refusal %v does not mention %q", err, tc.want)
			}
			if plan.Workspace != nil {
				t.Fatal("an illegal exception set the workspace")
			}
			if plan.sessionPathsReady {
				t.Fatal("an illegal exception marked session paths ready")
			}
			if err := plan.EnsureWorkspace(context.Background()); err != nil {
				t.Fatalf("EnsureWorkspace error = %v, want nil no-op without a session", err)
			}
			if err := plan.StartFilesystem(context.Background()); err == nil {
				t.Fatal("StartFilesystem succeeded with an illegal exception")
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("StartFilesystem refusal %v does not mention %q", err, tc.want)
			}
			if plan.sessionID != "" || plan.sessionDir != "" || plan.mountDir != "" || plan.filesystem != nil {
				t.Fatalf("session resources allocated before the entry: id %q dir %q mount %q fs %v",
					plan.sessionID, plan.sessionDir, plan.mountDir, plan.filesystem)
			}
			for _, base := range []string{cfg.Sandbox.Mount, cfg.Sandbox.Cache} {
				if _, err := os.Stat(base); !os.IsNotExist(err) {
					t.Fatalf("base %s was created for an illegal exception: %v", base, err)
				}
			}
		})
	}
}

// The resolved anchors frozen into the snapshot must reach the layout and the
// worker spec verbatim, and a later change to the anchor location must not
// rewrite them: the snapshot is what pins the exception.
func TestExcludeSession__FrozenAnchorsReachLayoutAndSpec(t *testing.T) {
	dir := t.TempDir()
	agent := filepath.Join(dir, "agent")
	if err := os.MkdirAll(filepath.Join(agent, "tasks", "alpha", "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(agent, alias); err != nil {
		t.Fatal(err)
	}
	cfg := testCfg()
	cfg.Sandbox.Mount = filepath.Join(dir, "mount")
	cfg.Sandbox.Cache = filepath.Join(dir, "cache")
	glob := filepath.Join(alias, "tasks", "*", "home")
	cfg.Local.ExcludePaths = []string{glob}
	plan := &Plan{Cfg: cfg}
	if err := plan.SetWorkspace(filepath.Join(dir, "remote", "workdir"), ""); err != nil {
		t.Fatal(err)
	}

	excludes := plan.Excludes.Patterns()
	if len(excludes) != 1 {
		t.Fatalf("declared %d exceptions, want 1", len(excludes))
	}
	if !excludes[0].Glob || excludes[0].Path != glob {
		t.Fatalf("exception = %+v, want the declared glob %q", excludes[0], glob)
	}
	resolved := excludes[0].AnchorResolved
	want := filepath.Join(agent, "tasks")
	if resolved != want {
		t.Fatalf("resolved anchor = %q, want the aliased tree %q", resolved, want)
	}

	layout := plan.Layout()
	if len(layout.ExcludePatterns) != 1 {
		t.Fatalf("layout exceptions = %+v, want 1", layout.ExcludePatterns)
	}
	got := layout.ExcludePatterns[0]
	if got.Path != glob || !got.Glob || got.Anchor != excludes[0].Anchor || got.AnchorResolved != resolved {
		t.Fatalf("layout exception = %+v, want the frozen snapshot %q %v %q %q",
			got, glob, true, excludes[0].Anchor, resolved)
	}

	delivered := plan.excludeSpecs()
	if len(delivered) != 1 || delivered[0] != (excludeSpec{Path: got.Path, Glob: got.Glob, Anchor: got.Anchor, AnchorResolved: got.AnchorResolved}) {
		t.Fatalf("spec exceptions = %+v, want them identical to the layout's %+v", delivered, got)
	}

	// Move the anchor away: the frozen snapshot must keep the exception it
	// recorded, so the worker still excludes the original location.
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "other", "tasks"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "other"), alias); err != nil {
		t.Fatal(err)
	}
	if after := plan.Layout().ExcludePatterns[0]; after.AnchorResolved != resolved {
		t.Fatalf("layout exception changed after the anchor moved: %+v, want %q", after, resolved)
	}
	if after := plan.excludeSpecs()[0]; after.AnchorResolved != resolved {
		t.Fatalf("spec exception changed after the anchor moved: %+v, want %q", after, resolved)
	}

	// A canonical pattern built from the frozen anchor must describe the same
	// exception the snapshot recorded.
	canonicalExclusions, err := paths.NewExclusions([]string{filepath.Join(resolved, "*", "home")})
	if err != nil {
		t.Fatal(err)
	}
	canonical := canonicalExclusions.Patterns()[0]
	if canonical.Anchor != want || canonical.AnchorResolved == "" {
		t.Fatalf("canonical pattern = %+v, want anchor %q", canonical, want)
	}
}

// A spec carrying an illegal ExcludePatterns entry must be refused by the
// worker before it serves anything: the mount state rejects the entry during
// construction, so the failure reaches the controller through the ready handshake.
func TestExcludeWorker__IllegalSpecExceptionRejectedBeforeServing(t *testing.T) {
	if os.Getenv("RSBX_EXCLSE_RUN") != "" {
		os.Args = []string{"rsbx", filesystemFlag, "3"}
		MaybeRunFilesystem()
		os.Exit(0)
	}
	plan, cfg := covBAllocPlan(t)
	resources, err := plan.filesystemResources()
	if err != nil {
		t.Fatal(err)
	}
	helpers := t.TempDir()
	for _, helper := range []string{"rsbx-tramp", "rsbx-guard"} {
		if err := os.WriteFile(filepath.Join(helpers, helper), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	spec, err := json.Marshal(filesystemSpec{
		Config: *cfg, ExeDir: helpers, Mount: plan.Mount, Cache: plan.Cache,
		SessionID: plan.sessionID, Session: plan.sessionToken, Resources: resources,
		ExcludePatterns: []excludeSpec{{Path: "skills"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	specR, specW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	leaseR, leaseW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := specW.WriteString(string(spec)); err != nil {
		t.Fatal(err)
	}
	if err := specW.Close(); err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd := exec.Command(os.Args[0], "-test.run=TestExcludeWorker__IllegalSpecExceptionRejectedBeforeServing")
	cmd.Env = append(os.Environ(), "RSBX_EXCLSE_RUN=1")
	cmd.ExtraFiles = []*os.File{specR, readyW, leaseR}
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []*os.File{specR, readyW, leaseR} {
		_ = f.Close()
	}
	var status filesystemReady
	decodeErr := json.NewDecoder(readyR).Decode(&status)
	_ = readyR.Close()
	_ = leaseW.Close()
	waitErr := cmd.Wait()

	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) || exitErr.ExitCode() != 127 {
		t.Fatalf("worker exit = %v, want 127; stderr %s", waitErr, stderr.String())
	}
	if decodeErr != nil {
		t.Fatalf("worker wrote no ready result: %v", decodeErr)
	}
	want := `exclude path "skills" is not absolute`
	if status.Error == "" {
		t.Fatalf("worker reported a clean start for an illegal spec exception (session %q)", status.SessionID)
	} else if !strings.Contains(status.Error, want) {
		t.Fatalf("ready error = %q, want it to mention %q", status.Error, want)
	}
}
