//go:build linux

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"rsbx/internal/proto"
)

// An illegal exception (a relative path or a malformed glob) is refused while
// the plan is built, before the daemon is ever contacted. The real startup
// orchestration must therefore leave the daemon untouched: no connection, no
// filesystem request, no remote seed written, and no session entry started.
// A recording daemon observes both the connections it accepts and the
// requests they carry, so the test pins the absence rather than the no-op of
// a hand-built plan.
func TestRunCLIIllegalException__StopsBeforeDaemonWriteAndEntry(t *testing.T) {
	rsbxTestInstallHelpers(t)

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
			dir := t.TempDir()
			// Unix socket paths are limited to 108 bytes, so the socket gets a
			// short directory instead of the test-name-derived temp directory.
			sockDir, err := os.MkdirTemp("", "rsbxsock")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(sockDir) })
			socket := filepath.Join(sockDir, "daemon.sock")
			mount := filepath.Join(dir, "view")
			cache := filepath.Join(dir, "cache")
			seed := filepath.Join(dir, "seed")
			workspace := filepath.Join(dir, "remote", "workdir")
			if err := os.MkdirAll(seed, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(seed, "AGENTS.md"), []byte("seeded\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			// The entry is an observable fixture: when it starts it writes a
			// sentinel. An illegal exception stops the session before the entry
			// is ever launched, so the sentinel must not appear; that is the
			// direct observation the daemon and workspace checks cannot give.
			// The script never embeds the temp directory path in its body: the
			// path travels as the script's own argv[0], a single shell
			// argument, so a path containing spaces cannot split into words
			// and hide an early entry start from the check below.
			entryScript := filepath.Join(dir, "entry.sh")
			sentinel := filepath.Join(dir, "entry-ran")
			if err := os.WriteFile(entryScript, []byte("#!/bin/sh\ntouch \"${0%.sh}-ran\"\n"), 0o755); err != nil {
				t.Fatal(err)
			}

			rec := rsbxTestRecordingDaemon(t, socket)

			body := fmt.Sprintf(`[daemon]
transport = "unix"
socket = %q

[local]
allow = ["/bin/sh"]
entry = %q
exclude_paths = [%q]

[sandbox]
mount = %q
cache = %q
unshare_user = false
`, socket, entryScript, tc.exclude, mount, cache)
			configPath := rsbxTestWriteConfig(t, body)

			// The workspace and the seed would be written through the daemon's
			// filesystem channel; asking for both puts every remote-writing
			// phase in the path an accepted exception would take.
			code, _, stderr := rsbxTestRunCLI(t,
				"-config", configPath,
				"-workspace", workspace,
				"-workspace-seed", seed,
			)
			if code != 1 {
				t.Fatalf("exit = %d, want 1 (stderr %q)", code, stderr)
			}
			if !strings.Contains(stderr, tc.want) {
				t.Fatalf("stderr does not name the invalid exception %q: %q", tc.want, stderr)
			}
			if got := rec.connections(); got != 0 {
				t.Fatalf("daemon accepted %d connection(s) for an illegal exception", got)
			}
			if got := rec.requests(); got != 0 {
				t.Fatalf("daemon received %d filesystem request(s) for an illegal exception", got)
			}
			// The seed copy and the session entry both travel through the
			// daemon; neither happened, so nothing was created on either side.
			if _, err := os.Stat(workspace); !os.IsNotExist(err) {
				t.Fatalf("remote workspace %s was written for an illegal exception: %v", workspace, err)
			}
			if _, err := os.Stat(mount); !os.IsNotExist(err) {
				t.Fatalf("mount base %s was created for an illegal exception: %v", mount, err)
			}
			if _, err := os.Stat(cache); !os.IsNotExist(err) {
				t.Fatalf("cache base %s was created for an illegal exception: %v", cache, err)
			}
			if entries, err := os.ReadDir(dir); err == nil {
				for _, entry := range entries {
					if strings.HasPrefix(entry.Name(), "session-") {
						t.Fatalf("session directory %s was allocated for an illegal exception", entry.Name())
					}
				}
			}
			if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
				t.Fatalf("entry started and wrote the sentinel %s for an illegal exception: %v", sentinel, err)
			}
		})
	}
}

// rsbxTestRecordingDaemon accepts connections on a socket and records how many
// it accepted and how many filesystem requests they carried, then answers each
// request with an error so a client that got through the refusal fails fast
// instead of blocking. It keeps the daemon side observable without standing up
// the real remote tree.
func rsbxTestRecordingDaemon(t *testing.T, socket string) *rsbxTestDaemonRecorder {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	rec := &rsbxTestDaemonRecorder{}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			rec.seen()
			go rec.serve(conn)
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		<-stopped
	})
	return rec
}

type rsbxTestDaemonRecorder struct {
	conns atomic.Uint64
	reqs  atomic.Uint64
}

func (r *rsbxTestDaemonRecorder) seen() {
	r.conns.Add(1)
}

func (r *rsbxTestDaemonRecorder) connections() uint64 {
	return r.conns.Load()
}

func (r *rsbxTestDaemonRecorder) requests() uint64 {
	return r.reqs.Load()
}

func (r *rsbxTestDaemonRecorder) serve(conn net.Conn) {
	defer conn.Close()
	var mu sync.Mutex
	writeErr := func(resp *proto.FxResp) {
		mu.Lock()
		defer mu.Unlock()
		_ = proto.WriteFxResp(conn, resp)
	}
	for {
		frame, err := proto.ReadFrame(conn)
		if err != nil {
			return
		}
		if frame.Type != proto.TFxReq {
			continue
		}
		req, err := proto.DecodeFxReq(frame.Payload)
		if err != nil {
			return
		}
		r.reqs.Add(1)
		writeErr(&proto.FxResp{ID: req.ID, Kind: proto.KErr, Err: "recording daemon"})
	}
}
