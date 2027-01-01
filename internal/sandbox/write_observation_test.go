package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rsbx/internal/daemon"
	"rsbx/internal/fusefs"
)

const observationWorkerModule = "RSBX_OBS_WORKER"

// testObservationMounter stands in for the kernel mount so the worker's exit
// sequence and observation publish can run in the unit job, where a FUSE mount
// is unavailable. It performs the scenario's remote write before returning and
// records an independent client-side probe for report comparison.
func testObservationMounter(plan *Plan, _ *fusefs.Layout) (mountedFilesystem, error) {
	probePath := os.Getenv("RSBX_OBS_PROBE_PATH")
	payload := os.Getenv("RSBX_OBS_PAYLOAD")
	startMS := observationMonotonicMS()
	var writeErr error
	if remotePath := os.Getenv("RSBX_OBS_REMOTE_PATH"); remotePath != "" {
		if err := plan.Remote.WriteFile(remotePath, []byte(payload)); err != nil {
			writeErr = fmt.Errorf("probe write: %w", err)
		}
	}
	if probePath != "" {
		probe := observationProbe{
			StartMS:      startMS,
			EndMS:        observationMonotonicMS(),
			OK:           writeErr == nil,
			WriteCalls:   1,
			PayloadBytes: len(payload),
		}
		raw, err := json.Marshal(probe)
		if err != nil {
			return mountedFilesystem{}, fmt.Errorf("marshal probe: %w", err)
		}
		if err := os.WriteFile(probePath, raw, 0o600); err != nil {
			return mountedFilesystem{}, fmt.Errorf("write probe: %w", err)
		}
	}
	if writeErr != nil {
		return mountedFilesystem{}, writeErr
	}
	gateDir := os.Getenv("RSBX_OBS_GATE_DIR")
	fail := os.Getenv("RSBX_OBS_FAIL")
	return mountedFilesystem{
		unmount: func() error {
			if err := waitObservationGate(gateDir, "unmount"); err != nil {
				return err
			}
			if fail == "unmount" {
				return errors.New("forced unmount failure")
			}
			return nil
		},
		closeRoot: func() error {
			if err := waitObservationGate(gateDir, "closeroot"); err != nil {
				return err
			}
			if fail == "closeroot" {
				return errors.New("forced close failure")
			}
			return nil
		},
	}, nil
}

// waitObservationGate pauses a worker cleanup step until the test releases it,
// making the cleanup boundary observable instead of racing the process exit.
func waitObservationGate(dir, stage string) error {
	if dir == "" {
		return nil
	}
	if err := os.WriteFile(filepath.Join(dir, stage+".entered"), nil, 0o600); err != nil {
		return fmt.Errorf("signal %s cleanup gate: %w", stage, err)
	}
	release := filepath.Join(dir, stage+".release")
	for {
		if _, err := os.Stat(release); err == nil {
			return nil
		} else if !os.IsNotExist(err) {
			return err
		}
		time.Sleep(time.Millisecond)
	}
}

func waitObservationFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", path)
		}
		time.Sleep(time.Millisecond)
	}
}

func releaseObservationGate(t *testing.T, dir, stage string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, stage+".release"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readObservationProbe(t *testing.T, path string) observationProbe {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read independent write probe: %v", err)
	}
	var probe observationProbe
	if err := json.Unmarshal(raw, &probe); err != nil {
		t.Fatalf("decode independent write probe: %v", err)
	}
	return probe
}

func readDirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read output directory %s: %v", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func assertNoObservationArtifacts(t *testing.T, what, dir string) {
	t.Helper()
	if names := readDirNames(t, dir); len(names) != 0 {
		t.Fatalf("%s: unexpected observation artifacts in %s: %v", what, dir, names)
	}
}

func startObservationDaemon(t *testing.T) (string, *observationWire) {
	t.Helper()
	// Unix socket paths are limited to ~108 bytes; t.TempDir embeds the long subtest name.
	dir, err := os.MkdirTemp("", "rsbx-obs-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "daemon.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	wire := &observationWire{}
	srv := &daemon.Server{Logf: func(string, ...any) {}}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.ServeConn(newObservationTapConn(conn, wire))
		}
	}()
	return sock, wire
}

func writeHelperFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestRunFilesystemWriteObservation__PublishesOnExit(t *testing.T) {
	if os.Getenv(observationWorkerModule) == "1" {
		os.Args = []string{"rsbx", filesystemFlag, "3"}
		os.Exit(runFilesystem(3, testObservationMounter))
	}
	const payload = "observation payload\n"
	tests := []struct {
		name           string
		setObs         bool
		obsRel         string
		prefill        bool
		fail           string
		breakResources bool
		gateCleanup    bool
		wantExit       int
		wantStderr     []string
		wantCleanErr   bool
		wantPublished  bool
	}{
		{
			name: "unset writes nothing",
			// The observation file path is computed but the variable stays unset.
			obsRel:       "report.json",
			wantExit:     0,
			wantCleanErr: true,
		},
		{
			name:         "empty value writes nothing",
			setObs:       true,
			obsRel:       "",
			wantExit:     0,
			wantCleanErr: true,
		},
		{
			name:          "valid local path publishes after exit",
			setObs:        true,
			obsRel:        "report.json",
			wantExit:      0,
			wantCleanErr:  true,
			wantPublished: true,
		},
		{
			name:          "existing target keeps its bytes",
			setObs:        true,
			obsRel:        "report.json",
			prefill:       true,
			wantExit:      0,
			wantStderr:    []string{"write observation", "file exists"},
			wantPublished: false,
		},
		{
			name:          "missing parent is reported and not created",
			setObs:        true,
			obsRel:        filepath.Join("absent", "report.json"),
			wantExit:      0,
			wantStderr:    []string{"write observation parent"},
			wantPublished: false,
		},
		{
			name:          "publishes only after cleanup completes",
			setObs:        true,
			obsRel:        "report.json",
			gateCleanup:   true,
			wantExit:      0,
			wantCleanErr:  true,
			wantPublished: true,
		},
		{
			name:          "unmount failure still publishes",
			setObs:        true,
			obsRel:        "report.json",
			fail:          "unmount",
			wantExit:      1,
			wantStderr:    []string{"unmount", "forced unmount failure"},
			wantPublished: true,
		},
		{
			name:          "close failure still publishes",
			setObs:        true,
			obsRel:        "report.json",
			fail:          "closeroot",
			wantExit:      1,
			wantStderr:    []string{"close host descriptors", "forced close failure"},
			wantPublished: true,
		},
		{
			name:           "resource release failure still publishes",
			setObs:         true,
			obsRel:         "report.json",
			breakResources: true,
			wantExit:       1,
			wantStderr:     []string{"no longer names the allocated directory"},
			wantPublished:  true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sock, wire := startObservationDaemon(t)
			plan, cfg := covBAllocPlan(t)
			cfg.Daemon.Socket = sock
			exeDir := t.TempDir()
			writeHelperFile(t, filepath.Join(exeDir, "rsbx-tramp"))
			writeHelperFile(t, filepath.Join(exeDir, "rsbx-guard"))
			resources, err := plan.filesystemResources()
			if err != nil {
				t.Fatal(err)
			}
			obsDir := t.TempDir()
			childDir := t.TempDir()
			gateDir := t.TempDir()
			remotePath := filepath.Join(t.TempDir(), "remote.txt")
			obsPath := filepath.Join(obsDir, tc.obsRel)
			const sentinel = "keep me\n"
			if tc.prefill {
				if err := os.WriteFile(obsPath, []byte(sentinel), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			specBytes, err := json.Marshal(filesystemSpec{
				Config: *cfg, ExeDir: exeDir, Mount: plan.Mount, Cache: plan.Cache,
				SessionID: plan.sessionID, Session: plan.sessionToken, Resources: resources,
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
			if _, err := specW.Write(specBytes); err != nil {
				t.Fatal(err)
			}
			if err := specW.Close(); err != nil {
				t.Fatal(err)
			}
			probePath := filepath.Join(t.TempDir(), "probe.json")
			var stderr strings.Builder
			cmd := exec.Command(os.Args[0], "-test.run=TestRunFilesystemWriteObservation__PublishesOnExit")
			env := []string{}
			for _, kv := range os.Environ() {
				if strings.HasPrefix(kv, "RSBX_WRITE_OBSERVATION=") || strings.HasPrefix(kv, "RSBX_OBS_") {
					continue
				}
				env = append(env, kv)
			}
			env = append(env,
				observationWorkerModule+"=1",
				"RSBX_OBS_REMOTE_PATH="+remotePath,
				"RSBX_OBS_PAYLOAD="+payload,
				"RSBX_OBS_FAIL="+tc.fail,
				"RSBX_OBS_PROBE_PATH="+probePath,
			)
			if tc.gateCleanup {
				env = append(env, "RSBX_OBS_GATE_DIR="+gateDir)
			}
			if tc.setObs {
				value := ""
				if tc.obsRel != "" {
					value = obsPath
				}
				env = append(env, "RSBX_WRITE_OBSERVATION="+value)
			}
			cmd.Env = env
			cmd.Dir = childDir
			cmd.ExtraFiles = []*os.File{specR, readyW, leaseR}
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			for _, f := range []*os.File{specR, readyW, leaseR} {
				_ = f.Close()
			}
			leaseClosed := false
			closeLease := func() {
				if !leaseClosed {
					_ = leaseW.Close()
					leaseClosed = true
				}
			}
			waited := false
			var waitErr error
			waitWorker := func() error {
				if !waited {
					waitErr = cmd.Wait()
					waited = true
				}
				return waitErr
			}
			defer func() {
				if waited {
					return
				}
				closeLease()
				if tc.gateCleanup {
					_ = os.WriteFile(filepath.Join(gateDir, "unmount.release"), nil, 0o600)
					_ = os.WriteFile(filepath.Join(gateDir, "closeroot.release"), nil, 0o600)
				}
				_ = cmd.Wait()
				waited = true
			}()
			var ready filesystemReady
			decodeErr := json.NewDecoder(readyR).Decode(&ready)
			_ = readyR.Close()
			if decodeErr != nil {
				closeLease()
				_ = waitWorker()
				t.Fatalf("worker wrote no ready result: %v; stderr %s", decodeErr, stderr.String())
			}
			if ready.Error != "" || ready.SessionID != plan.sessionID {
				closeLease()
				_ = waitWorker()
				t.Fatalf("ready = %+v, want session %s without error", ready, plan.sessionID)
			}
			if tc.wantPublished {
				assertNoObservationArtifacts(t, "observation published while the session was still running", obsDir)
			}
			if tc.prefill {
				if got, err := os.ReadFile(obsPath); err != nil || string(got) != sentinel {
					closeLease()
					_ = waitWorker()
					t.Fatalf("observation target changed before exit: %q, %v", got, err)
				}
			}
			if tc.breakResources {
				if err := os.Rename(plan.Mount, plan.Mount+".old"); err != nil {
					closeLease()
					_ = waitWorker()
					t.Fatal(err)
				}
				if err := os.Mkdir(plan.Mount, 0o700); err != nil {
					closeLease()
					_ = waitWorker()
					t.Fatal(err)
				}
			}
			if tc.gateCleanup {
				closeLease()
				waitObservationFile(t, filepath.Join(gateDir, "unmount.entered"))
				assertNoObservationArtifacts(t, "observation published before mount cleanup completed", obsDir)
				releaseObservationGate(t, gateDir, "unmount")
				waitObservationFile(t, filepath.Join(gateDir, "closeroot.entered"))
				assertNoObservationArtifacts(t, "observation published before host descriptor cleanup completed", obsDir)
				releaseObservationGate(t, gateDir, "closeroot")
			}
			closeLease()
			waitErr = waitWorker()
			exitCode := 0
			if waitErr != nil {
				var exitErr *exec.ExitError
				if !errors.As(waitErr, &exitErr) {
					t.Fatalf("worker wait: %v; stderr %s", waitErr, stderr.String())
				}
				exitCode = exitErr.ExitCode()
			}
			if exitCode != tc.wantExit {
				t.Fatalf("worker exit = %d, want %d; stderr %s", exitCode, tc.wantExit, stderr.String())
			}
			if tc.wantCleanErr && stderr.Len() != 0 {
				t.Fatalf("worker wrote unexpected stderr: %s", stderr.String())
			}
			for _, want := range tc.wantStderr {
				if !strings.Contains(stderr.String(), want) {
					t.Fatalf("stderr = %s, want substring %q", stderr.String(), want)
				}
			}
			if got, err := os.ReadFile(remotePath); err != nil || string(got) != payload {
				t.Fatalf("remote write result = %q, %v; want unchanged write outcome %q", got, err, payload)
			}
			probe := readObservationProbe(t, probePath)
			assertIndependentWriteRecord(t, wire, probe, len(payload))
			if tc.wantPublished {
				raw, err := os.ReadFile(obsPath)
				if err != nil {
					t.Fatal(err)
				}
				validatePublishedObservation(t, raw, plan.sessionID, payload, probe, wire)
				leftovers, err := filepath.Glob(filepath.Join(filepath.Dir(obsPath), ".rsbx-write-observation-*"))
				if err != nil {
					t.Fatal(err)
				}
				if len(leftovers) != 0 {
					t.Fatalf("published report left temporary files: %v", leftovers)
				}
				assertNoObservationArtifacts(t, "worker cwd", childDir)
			} else if tc.prefill {
				if names := readDirNames(t, obsDir); len(names) != 1 || names[0] != "report.json" {
					t.Fatalf("existing observation target directory = %v, want only report.json", names)
				}
				if got, err := os.ReadFile(obsPath); err != nil || string(got) != sentinel {
					t.Fatalf("existing observation target = %q, %v; want sentinel %q", got, err, sentinel)
				}
				assertNoObservationArtifacts(t, "worker cwd", childDir)
			} else {
				assertNoObservationArtifacts(t, "isolated output directory", obsDir)
				assertNoObservationArtifacts(t, "worker cwd", childDir)
				if tc.obsRel == filepath.Join("absent", "report.json") {
					if _, err := os.Stat(filepath.Join(obsDir, "absent")); !os.IsNotExist(err) {
						t.Fatalf("missing observation parent was created: %v", err)
					}
				}
			}
			if tc.wantExit == 0 {
				for _, dir := range []string{plan.Mount, plan.Cache} {
					if _, err := os.Stat(dir); !os.IsNotExist(err) {
						t.Fatalf("worker left session resource %s behind: %v", dir, err)
					}
				}
			}
		})
	}
}
