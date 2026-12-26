package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"rsbx/internal/daemon"
	"rsbx/internal/proto"
)

type realDaemon struct {
	socket  string
	ctl     string
	pidfile string
	cmd     *exec.Cmd
	logPath string
	exited  chan struct{}
}

func startRealDaemon(t *testing.T, socketDir string, versionEnv ...string) *realDaemon {
	t.Helper()
	socket := filepath.Join(socketDir, "d.sock")
	d := &realDaemon{
		socket:  socket,
		ctl:     socket + ".ctl",
		pidfile: filepath.Join(socketDir, "candidate.pid"),
		logPath: filepath.Join(socketDir, "daemon.log"),
		exited:  make(chan struct{}),
	}
	d.cmd = rsbxTestDaemonHelper(context.Background(), t, "serve",
		append([]string{
			"RSBX_TEST_RSBXD_SOCKET=" + socket,
			"RSBX_TEST_RSBXD_CONTROL=" + d.ctl,
			"RSBX_TEST_RSBXD_PIDFILE=" + d.pidfile,
		}, versionEnv...)...)
	logFile, err := os.Create(d.logPath)
	if err != nil {
		t.Fatal(err)
	}
	d.cmd.Stderr = logFile
	t.Cleanup(func() { logFile.Close() })
	if err := d.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = d.cmd.Wait()
		close(d.exited)
	}()
	t.Cleanup(func() {
		if pid, ok := readPIDFile(d.pidfile); ok {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		select {
		case <-d.exited:
		default:
			_ = d.cmd.Process.Kill()
			<-d.exited
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := daemon.SendControl(d.ctl, daemon.ControlRequest{Op: "query"}); err == nil {
			break
		}
		if time.Now().After(deadline) {
			raw, _ := os.ReadFile(d.logPath)
			t.Fatalf("daemon control entry %s never answered; log:\n%s", d.ctl, raw)
		}
		time.Sleep(5 * time.Millisecond)
	}
	deadline = time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("unix", d.socket, time.Second)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon socket %s never accepted: %v", d.socket, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	return d
}

func waitPath(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never appeared", path)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitExit(t *testing.T, d *realDaemon, what string) {
	t.Helper()
	select {
	case <-d.exited:
	case <-time.After(10 * time.Second):
		_ = d.cmd.Process.Signal(syscall.SIGQUIT)
		select {
		case <-d.exited:
		case <-time.After(2 * time.Second):
		}
		raw, _ := os.ReadFile(d.logPath)
		t.Fatalf("%s did not exit; log:\n%s", what, raw)
	}
}

func waitClosed(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s never reached the expected state", what)
	}
}

// candidateArtifact writes a shell wrapper that runs this test binary as a
// real handover candidate (or probe), so the upgrade crosses a real exec with
// inherited descriptors instead of calling RunUnix in-process.
func candidateArtifact(t *testing.T, dir string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "rsbxd-candidate")
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"-handover-probe\" ]; then\n" +
		"  RSBX_TEST_RSBXD_PROBE=1 exec " + self + " -test.run='^TestDaemonHandoverProbeHelper$'\n" +
		"fi\n" +
		"if [ -n \"$RSBX_TEST_RSBXD_PIDFILE\" ]; then echo $$ > \"$RSBX_TEST_RSBXD_PIDFILE\"; fi\n" +
		"if [ -n \"$RSBX_TEST_RSBXD_CANDIDATE_GATE\" ]; then\n" +
		"  while [ ! -e \"$RSBX_TEST_RSBXD_CANDIDATE_GATE\" ]; do sleep 0.01; done\n" +
		"fi\n" +
		"exec " + self + " -test.run='^TestDaemonMainHelper$'\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func dialRequest(t *testing.T, socket string, typ byte, payload []byte) (netConn, error) {
	t.Helper()
	c, err := dialUnix(socket)
	if err != nil {
		return nil, err
	}
	if err := proto.WriteFrame(c, typ, payload); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

type netConn interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
	SetReadDeadline(time.Time) error
}

func dialUnix(socket string) (netConn, error) {
	return net.Dial("unix", socket)
}

// startControlledSession opens one command that prints "first", then waits for
// a trigger file before printing "second" and exiting with the contract's
// non-zero status. It lets a test span the switch with the same connection.
type controlledSession struct {
	conn   netConn
	ready  string
	exited bool
}

func startControlledSession(t *testing.T, socket, trigger string) *controlledSession {
	t.Helper()
	script := "printf first; while [ ! -e " + trigger + " ]; do sleep 0.01; done; printf second; exit 7"
	req := &proto.ExecReq{Target: "/bin/sh", Argv: []string{"/bin/sh", "-c", script}}
	c, err := dialRequest(t, socket, proto.TExec, req.Encode())
	if err != nil {
		t.Fatal(err)
	}
	cs := &controlledSession{conn: c}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		f, err := proto.ReadFrame(c)
		if err != nil {
			t.Fatalf("read session setup: %v", err)
		}
		if f.Type == proto.TStdout {
			cs.ready += string(f.Payload)
			if strings.Contains(cs.ready, "first") {
				_ = c.SetReadDeadline(time.Time{})
				return cs
			}
		}
	}
}

// finish writes the trigger and reads the same connection to its final status.
func (cs *controlledSession) finish(t *testing.T, trigger string) string {
	t.Helper()
	if err := os.WriteFile(trigger, []byte("go"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = cs.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var after strings.Builder
	for {
		f, err := proto.ReadFrame(cs.conn)
		if err != nil {
			t.Fatalf("read session finish: %v", err)
		}
		if f.Type == proto.TStdout || f.Type == proto.TStderr {
			after.Write(f.Payload)
		}
		if f.Type == proto.TExit {
			if code := proto.ParseExit(f.Payload); code != 7 {
				t.Fatalf("controlled command exit = %d, want 7", code)
			}
			_ = cs.conn.SetReadDeadline(time.Time{})
			return after.String()
		}
	}
}

func controlQuery(t *testing.T, ctl, attempt string) daemon.ControlResponse {
	t.Helper()
	resp, err := daemon.SendControl(ctl, daemon.ControlRequest{Op: "query", Attempt: attempt})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func waitQuery(t *testing.T, ctl, attempt, what string, cond func(daemon.ControlResponse) bool) daemon.ControlResponse {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var last daemon.ControlResponse
	for {
		resp, err := daemon.SendControl(ctl, daemon.ControlRequest{Op: "query", Attempt: attempt})
		if err == nil {
			last = resp
			if resp.OK && resp.Attempt != nil && cond(resp) {
				return resp
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("attempt %s never reached %s (last %+v, err %v)", attempt, what, last, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitPIDFile(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		raw, err := os.ReadFile(path)
		if err == nil {
			if pid, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && pid > 0 {
				return pid
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("pid file %s never appeared", path)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitProcessGone(t *testing.T, pid int, what string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s (pid %d) was not reclaimed", what, pid)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type fxClient struct {
	t    *testing.T
	conn netConn
	next uint32
}

func openFxSession(t *testing.T, socket, token string) *fxClient {
	t.Helper()
	c, err := dialUnix(socket)
	if err != nil {
		t.Fatalf("dial filesystem session: %v", err)
	}
	if err := proto.WriteFrame(c, proto.TSession, proto.SessionPayload(token)); err != nil {
		c.Close()
		t.Fatalf("write session frame: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		f, err := proto.ReadFrame(c)
		if err != nil {
			c.Close()
			t.Fatalf("read initial session invalidation: %v", err)
		}
		if f.Type == proto.TInvalidate {
			break
		}
		t.Fatalf("opening session connection got frame %#x, want TInvalidate", f.Type)
	}
	_ = c.SetReadDeadline(time.Time{})
	return &fxClient{t: t, conn: c}
}

func (c *fxClient) call(req *proto.FxReq) *proto.FxResp {
	c.t.Helper()
	c.next++
	req.ID = c.next
	if err := proto.WriteFxReq(c.conn, req); err != nil {
		c.t.Fatalf("write fx op %d: %v", req.Op, err)
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer c.conn.SetReadDeadline(time.Time{})
	for {
		f, err := proto.ReadFrame(c.conn)
		if err != nil {
			c.t.Fatalf("read fx op %d response: %v", req.Op, err)
		}
		if f.Type == proto.TInvalidate {
			continue
		}
		if f.Type != proto.TFxResp {
			c.t.Fatalf("fx response frame %#x, want TFxResp", f.Type)
		}
		resp, err := proto.DecodeFxResp(f.Payload)
		if err != nil {
			c.t.Fatalf("decode fx response: %v", err)
		}
		if resp.ID != req.ID {
			c.t.Fatalf("fx response id %d, want %d", resp.ID, req.ID)
		}
		return resp
	}
}

func (c *fxClient) open(path string, flags, mode uint32) uint64 {
	c.t.Helper()
	resp := c.call(&proto.FxReq{Op: proto.FxOpen, Path: path, Flags: flags, Mode: mode})
	if resp.Kind != proto.KHandle {
		c.t.Fatalf("FxOpen %s kind=%d err=%q errno=%d", path, resp.Kind, resp.Err, resp.Errno)
	}
	return resp.Handle
}

func (c *fxClient) pwrite(h uint64, off int64, data []byte) {
	c.t.Helper()
	resp := c.call(&proto.FxReq{Op: proto.FxPwrite, Handle: h, Offset: off, Data: data})
	if resp.Kind != proto.KOk || int(resp.Count) != len(data) {
		c.t.Fatalf("FxPwrite offset=%d kind=%d count=%d err=%q errno=%d", off, resp.Kind, resp.Count, resp.Err, resp.Errno)
	}
}

func (c *fxClient) pread(h uint64, off int64, size uint32) []byte {
	c.t.Helper()
	resp := c.call(&proto.FxReq{Op: proto.FxPread, Handle: h, Offset: off, Size: size})
	if resp.Kind != proto.KData || int(resp.Count) != len(resp.Data) {
		c.t.Fatalf("FxPread offset=%d kind=%d count=%d len=%d err=%q errno=%d", off, resp.Kind, resp.Count, len(resp.Data), resp.Err, resp.Errno)
	}
	return append([]byte(nil), resp.Data...)
}

func (c *fxClient) closeHandle(h uint64) {
	c.t.Helper()
	resp := c.call(&proto.FxReq{Op: proto.FxClose, Handle: h})
	if resp.Kind != proto.KOk {
		c.t.Fatalf("FxClose kind=%d err=%q errno=%d", resp.Kind, resp.Err, resp.Errno)
	}
}

func (c *fxClient) close() { _ = c.conn.Close() }

func startMarkedSession(t *testing.T, socket, session, trigger string) *controlledSession {
	t.Helper()
	script := "printf start-marker; while [ ! -e " + trigger + " ]; do sleep 0.01; done; printf end-marker; exit 7"
	req := &proto.ExecReq{Target: "/bin/sh", Argv: []string{"/bin/sh", "-c", script}, Session: session}
	c, err := dialRequest(t, socket, proto.TExec, req.Encode())
	if err != nil {
		t.Fatal(err)
	}
	cs := &controlledSession{conn: c}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		f, err := proto.ReadFrame(c)
		if err != nil {
			t.Fatalf("read marked session setup: %v", err)
		}
		if f.Type == proto.TStdout {
			cs.ready += string(f.Payload)
			if strings.Contains(cs.ready, "start-marker") {
				_ = c.SetReadDeadline(time.Time{})
				return cs
			}
		}
	}
}

func startScriptExec(t *testing.T, socket, session, script string) netConn {
	t.Helper()
	req := &proto.ExecReq{Target: "/bin/sh", Argv: []string{"/bin/sh", "-c", script}, Session: session}
	c, err := dialRequest(t, socket, proto.TExec, req.Encode())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func readExecUntilMarker(t *testing.T, c netConn, marker string) string {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var out strings.Builder
	for {
		f, err := proto.ReadFrame(c)
		if err != nil {
			t.Fatalf("read exec before %q: %v", marker, err)
		}
		switch f.Type {
		case proto.TStdout, proto.TStderr:
			out.Write(f.Payload)
			if strings.Contains(out.String(), marker) {
				_ = c.SetReadDeadline(time.Time{})
				return out.String()
			}
		case proto.TExit:
			t.Fatalf("exec exited before marker %q (status %d): %q", marker, proto.ParseExit(f.Payload), out.String())
		case proto.TErr:
			t.Fatalf("exec error before marker %q: %s", marker, f.Payload)
		}
	}
}

func readExecResult(t *testing.T, c netConn) (string, int) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer c.SetReadDeadline(time.Time{})
	var out strings.Builder
	for {
		f, err := proto.ReadFrame(c)
		if err != nil {
			t.Fatalf("read exec result: %v", err)
		}
		switch f.Type {
		case proto.TStdout, proto.TStderr:
			out.Write(f.Payload)
		case proto.TExit:
			return out.String(), proto.ParseExit(f.Payload)
		case proto.TErr:
			t.Fatalf("exec error: %s", f.Payload)
		}
	}
}

func realDisconnect(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		strings.Contains(err.Error(), "connection reset") ||
		strings.Contains(err.Error(), "broken pipe") ||
		strings.Contains(err.Error(), "use of closed network connection")
}

func waitRealDisconnect(t *testing.T, c netConn, what string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		f, err := proto.ReadFrame(c)
		if err != nil {
			if !realDisconnect(err) {
				t.Fatalf("%s ended with %v, want a real disconnect instead of a test timeout", what, err)
			}
			return
		}
		if f.Type == proto.TExit {
			t.Fatalf("%s received TExit status %d before disconnect", what, proto.ParseExit(f.Payload))
		}
	}
}

func TestLiveUpgrade__OldSessionContinuesAndOldExitsAfterDrain(t *testing.T) {
	dir, err := os.MkdirTemp("", "rsbxdreal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	oldDaemon := startRealDaemon(t, dir)
	candidate := candidateArtifact(t, dir)

	trigger := filepath.Join(dir, "trigger")
	oldSession := startControlledSession(t, oldDaemon.socket, trigger)
	defer oldSession.conn.Close()

	resp, err := daemon.SendControl(oldDaemon.ctl, daemon.ControlRequest{Op: "upgrade", Candidate: candidate})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Attempt == nil {
		t.Fatalf("upgrade request = %+v", resp)
	}
	attempt := resp.Attempt.ID

	draining := waitQuery(t, oldDaemon.ctl, attempt, "draining with new receiver accepting", func(r daemon.ControlResponse) bool {
		return r.Attempt.Phase == daemon.PhaseDraining && r.Attempt.ReceiverAccepting
	})
	if draining.Attempt.ReceiverGeneration == draining.Attempt.SourceGeneration {
		t.Fatalf("receiver did not move to the candidate: %+v", draining.Attempt)
	}
	if draining.Attempt.OldUnsettled != 1 {
		t.Fatalf("old unsettled connections = %d, want 1", draining.Attempt.OldUnsettled)
	}
	select {
	case <-oldDaemon.exited:
		t.Fatal("old generation exited while its session was still open")
	default:
	}
	// The same connection keeps running its command and finishes on the old
	// generation after the switch, with its original exit status.
	continued := oldSession.finish(t, trigger)
	if !strings.Contains(continued, "second") {
		t.Fatalf("old session did not continue to completion: %q", continued)
	}
	// New connections are served by the candidate on the same socket path.
	newSession, err := dialRequest(t, oldDaemon.socket, proto.TExec, (&proto.ExecReq{
		Target: "/bin/sh",
		Argv:   []string{"/bin/sh", "-c", "printf new-ok"},
	}).Encode())
	if err != nil {
		t.Fatalf("dial after transfer: %v", err)
	}
	defer newSession.Close()
	var out strings.Builder
	for {
		f, err := proto.ReadFrame(newSession)
		if err != nil {
			t.Fatalf("new session read: %v", err)
		}
		if f.Type == proto.TStdout {
			out.Write(f.Payload)
		}
		if f.Type == proto.TExit {
			if code := proto.ParseExit(f.Payload); code != 0 {
				t.Fatalf("new session exit = %d", code)
			}
			break
		}
	}
	if out.String() != "new-ok" {
		t.Fatalf("new session output = %q", out.String())
	}
	oldSession.conn.Close()
	waitExit(t, oldDaemon, "old generation")
	done := controlQuery(t, oldDaemon.ctl, attempt)
	if !done.OK || done.Attempt.Phase != daemon.PhaseCompleted || done.Attempt.EndMethod != daemon.EndNatural || !done.Attempt.OldExited {
		t.Fatalf("completed record = %+v", done)
	}

	// The new generation holds the instance reservation after the old one
	// exits: an ordinary second start is still refused.
	plain := rsbxTestDaemonHelper(context.Background(), t, "serve", "RSBX_TEST_RSBXD_SOCKET="+oldDaemon.socket)
	plainOut, plainErr := plain.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(plainErr, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("plain second instance after handover not refused: %v: %s", plainErr, plainOut)
	}
	if !strings.Contains(string(plainOut), "another rsbxd already serves this socket") {
		t.Fatalf("second instance refusal after handover = %q", plainOut)
	}

	// The same socket path is still served after the old generation is gone.
	after, err := dialRequest(t, oldDaemon.socket, proto.TExec, (&proto.ExecReq{
		Target: "/bin/true",
		Argv:   []string{"/bin/true"},
	}).Encode())
	if err != nil {
		t.Fatalf("dial after old exit: %v", err)
	}
	defer after.Close()
	for {
		f, err := proto.ReadFrame(after)
		if err != nil {
			t.Fatalf("after exit read: %v", err)
		}
		if f.Type == proto.TExit {
			if code := proto.ParseExit(f.Payload); code != 0 {
				t.Fatalf("after exit command exit = %d", code)
			}
			break
		}
	}
}

func TestLiveUpgrade__OpenHandleAndCommandContinueAcrossSwitch(t *testing.T) {
	dir, err := os.MkdirTemp("", "rsbxdcross")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	oldDaemon := startRealDaemon(t, dir)
	candidate := candidateArtifact(t, dir)

	session := "cross-switch-session"
	filePath := filepath.Join(dir, "shared.bin")
	otherPath := filepath.Join(dir, "same-session-new-op.bin")
	first := []byte("AAAA-first-\x01")
	second := []byte("BBBB-second-\x02")

	fx := openFxSession(t, oldDaemon.socket, session)
	defer fx.close()
	handle := fx.open(filePath, uint32(syscall.O_RDWR|syscall.O_CREAT), 0o600)
	fx.pwrite(handle, 0, first)

	trigger := filepath.Join(dir, "old-trigger")
	oldSession := startMarkedSession(t, oldDaemon.socket, session, trigger)
	defer oldSession.conn.Close()

	resp, err := daemon.SendControl(oldDaemon.ctl, daemon.ControlRequest{Op: "upgrade", Candidate: candidate})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Attempt == nil {
		t.Fatalf("upgrade request = %+v", resp)
	}
	attempt := resp.Attempt.ID
	draining := waitQuery(t, oldDaemon.ctl, attempt, "draining with two old connections", func(r daemon.ControlResponse) bool {
		return r.Attempt.Phase == daemon.PhaseDraining && r.Attempt.ReceiverAccepting && r.Attempt.OldUnsettled == 2
	})
	if draining.Attempt.ReceiverGeneration == draining.Attempt.SourceGeneration {
		t.Fatalf("receiver did not move to the candidate: %+v", draining.Attempt)
	}
	select {
	case <-oldDaemon.exited:
		t.Fatal("old generation exited while its handle and command were open")
	default:
	}

	// The same open handle continues write/read across the switch on the old
	// connection, in the recorded order.
	fx.pwrite(handle, int64(len(first)), second)
	got := fx.pread(handle, 0, uint32(len(first)+len(second)))
	want := append(append([]byte(nil), first...), second...)
	if !bytes.Equal(got, want) {
		t.Fatalf("cross-switch handle read = %q, want %q", got, want)
	}
	onDisk, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, want) {
		t.Fatalf("file content after switch = %q, want %q", onDisk, want)
	}

	// A new remote operation on the same session and connection works too.
	otherHandle := fx.open(otherPath, uint32(syscall.O_RDWR|syscall.O_CREAT|syscall.O_TRUNC), 0o600)
	fx.pwrite(otherHandle, 0, []byte("same-session-new-op"))
	gotOther := fx.pread(otherHandle, 0, uint32(len("same-session-new-op")))
	if string(gotOther) != "same-session-new-op" {
		t.Fatalf("same-session new op read = %q", gotOther)
	}
	fx.closeHandle(otherHandle)

	// The pre-switch command finishes on the old generation with its marker
	// delivered exactly once and its predetermined non-zero exit status.
	continued := oldSession.finish(t, trigger)
	if strings.Count(oldSession.ready, "start-marker") != 1 {
		t.Fatalf("start marker count = %d, want 1 (%q)", strings.Count(oldSession.ready, "start-marker"), oldSession.ready)
	}
	if strings.Count(continued, "end-marker") != 1 {
		t.Fatalf("end marker count = %d, want 1 (%q)", strings.Count(continued, "end-marker"), continued)
	}
	select {
	case <-oldDaemon.exited:
		t.Fatal("old generation exited while its open file handle was still held")
	default:
	}

	// A new session and new connections on the switched entry work.
	newTrigger := filepath.Join(dir, "new-trigger")
	newSession := startMarkedSession(t, oldDaemon.socket, "new-generation-session", newTrigger)
	defer newSession.conn.Close()
	quick, err := dialRequest(t, oldDaemon.socket, proto.TExec, (&proto.ExecReq{
		Target: "/bin/sh",
		Argv:   []string{"/bin/sh", "-c", "printf new-session-marker"},
	}).Encode())
	if err != nil {
		t.Fatalf("dial new generation session: %v", err)
	}
	defer quick.Close()
	quickOut, quickCode := readExecResult(t, quick)
	if quickOut != "new-session-marker" || quickCode != 0 {
		t.Fatalf("new generation session = %q, %d", quickOut, quickCode)
	}

	fx.close()
	waitExit(t, oldDaemon, "old generation")
	done := controlQuery(t, oldDaemon.ctl, attempt)
	if !done.OK || done.Attempt.Phase != daemon.PhaseCompleted || done.Attempt.EndMethod != daemon.EndNatural ||
		!done.Attempt.OldExited || !done.Attempt.ReceiverAccepting || done.Attempt.ReceiverGeneration != draining.Attempt.ReceiverGeneration {
		t.Fatalf("completed record = %+v", done)
	}
	if got := newSession.finish(t, newTrigger); !strings.Contains(got, "end-marker") {
		t.Fatalf("new generation session after old exit = %q", got)
	}
}

func TestLiveUpgrade__OldExitWaitsForIdleUninitializedAndUnsettledCleanup(t *testing.T) {
	dir, err := os.MkdirTemp("", "rsbxdbarrier")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	gatePath := filepath.Join(dir, "candidate-gate")
	t.Setenv("RSBX_TEST_RSBXD_CANDIDATE_GATE", gatePath)
	oldDaemon := startRealDaemon(t, dir)
	candidate := candidateArtifact(t, dir)

	resp, err := daemon.SendControl(oldDaemon.ctl, daemon.ControlRequest{Op: "upgrade", Candidate: candidate})
	if err != nil || !resp.OK || resp.Attempt == nil {
		t.Fatalf("upgrade = %+v, %v", resp, err)
	}
	attempt := resp.Attempt.ID
	// The candidate is held before it reports ready, so the old generation
	// keeps receiving while every old connection boundary is established.
	waitQuery(t, oldDaemon.ctl, attempt, "preparing", func(r daemon.ControlResponse) bool {
		return r.Attempt.Phase == daemon.PhasePreparing && !r.Attempt.CandidateReady && r.Attempt.TransferPoint == 0
	})

	idleFx := openFxSession(t, oldDaemon.socket, "idle-session")
	defer idleFx.close()
	rawUninit, err := dialUnix(oldDaemon.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer rawUninit.Close()

	childPID := filepath.Join(dir, "cleanup-child.pid")
	grandPID := filepath.Join(dir, "cleanup-grand.pid")
	release := filepath.Join(dir, "release-grandchild")
	script := fmt.Sprintf(
		`setsid sh -c 'echo $$ > "%s"; while [ ! -e "%s" ]; do sleep 0.01; done' & echo $$ > "%s"; printf cleanup-finished; exit 0`,
		grandPID, release, childPID)
	cleanupConn := startScriptExec(t, oldDaemon.socket, "cleanup-session", script)
	readExecUntilMarker(t, cleanupConn, "cleanup-finished")
	childPid := waitPIDFile(t, childPID)
	grandPid := waitPIDFile(t, grandPID)
	// The command itself has ended, but its escaped descendant still holds the
	// pipes, so session cleanup is not finished yet.
	waitProcessGone(t, childPid, "cleanup command")
	if err := syscall.Kill(grandPid, 0); err != nil {
		t.Fatalf("cleanup descendant %d disappeared before release: %v", grandPid, err)
	}

	waitQuery(t, oldDaemon.ctl, attempt, "three old connections accepted", func(r daemon.ControlResponse) bool {
		return r.Attempt.OldUnsettled == 3
	})
	cleanupConn.Close()
	waitQuery(t, oldDaemon.ctl, attempt, "cleanup stays unsettled after client close", func(r daemon.ControlResponse) bool {
		return r.Attempt.OldUnsettled == 3
	})
	select {
	case <-oldDaemon.exited:
		t.Fatal("old generation exited while session cleanup was still unsettled")
	default:
	}

	if err := os.WriteFile(gatePath, []byte("go"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitQuery(t, oldDaemon.ctl, attempt, "draining with three unsettled connections", func(r daemon.ControlResponse) bool {
		return r.Attempt.Phase == daemon.PhaseDraining && r.Attempt.ReceiverAccepting && r.Attempt.OldUnsettled == 3
	})
	select {
	case <-oldDaemon.exited:
		t.Fatal("old generation exited while idle, uninitialized and cleanup connections were open")
	default:
	}

	// Each boundary is released one at a time: the old generation stays until
	// the last connection settles.
	rawUninit.Close()
	waitQuery(t, oldDaemon.ctl, attempt, "uninitialized connection settled", func(r daemon.ControlResponse) bool {
		return r.Attempt.OldUnsettled == 2
	})
	select {
	case <-oldDaemon.exited:
		t.Fatal("old generation exited while idle and cleanup connections remained")
	default:
	}
	idleFx.close()
	waitQuery(t, oldDaemon.ctl, attempt, "idle session settled", func(r daemon.ControlResponse) bool {
		return r.Attempt.OldUnsettled == 1
	})
	select {
	case <-oldDaemon.exited:
		t.Fatal("old generation exited while session cleanup was still unsettled")
	default:
	}

	if err := os.WriteFile(release, []byte("go"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitExit(t, oldDaemon, "old generation")
	waitProcessGone(t, grandPid, "cleanup descendant")
	done := controlQuery(t, oldDaemon.ctl, attempt)
	if !done.OK || done.Attempt.Phase != daemon.PhaseCompleted || done.Attempt.EndMethod != daemon.EndNatural ||
		!done.Attempt.OldExited || !done.Attempt.ReceiverAccepting || done.Attempt.OldUnsettled != 0 {
		t.Fatalf("completed record after final settlement = %+v", done)
	}
	still, err := dialRequest(t, oldDaemon.socket, proto.TExec, (&proto.ExecReq{
		Target: "/bin/sh",
		Argv:   []string{"/bin/sh", "-c", "printf still-serving"},
	}).Encode())
	if err != nil {
		t.Fatalf("new connection after final settlement: %v", err)
	}
	defer still.Close()
	out, code := readExecResult(t, still)
	if out != "still-serving" || code != 0 {
		t.Fatalf("new generation after final settlement = %q, %d", out, code)
	}
}

func TestLiveUpgrade__InvalidCandidateKeepsOldServingAndRetrySucceeds(t *testing.T) {
	dir, err := os.MkdirTemp("", "rsbxdreal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	oldDaemon := startRealDaemon(t, dir)

	bad := filepath.Join(dir, "not-a-daemon")
	if err := os.WriteFile(bad, []byte("#!/bin/sh\necho not-a-daemon\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Replacing a file on disk alone does not start a handover or change the
	// receiving generation.
	if err := os.WriteFile(bad, []byte("#!/bin/sh\necho replaced-on-disk\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	noAttempt, err := daemon.SendControl(oldDaemon.ctl, daemon.ControlRequest{Op: "query"})
	if err != nil {
		t.Fatal(err)
	}
	if noAttempt.OK {
		t.Fatalf("disk-only replacement produced an attempt: %+v", noAttempt)
	}
	resp, err := daemon.SendControl(oldDaemon.ctl, daemon.ControlRequest{Op: "upgrade", Candidate: bad})
	if err != nil {
		t.Fatal(err)
	}
	if resp.OK || !strings.Contains(resp.Error, "not a compatible rsbxd artifact") {
		t.Fatalf("invalid candidate response = %+v", resp)
	}
	// The old generation still serves the same entry after the refusal.
	c, err := dialRequest(t, oldDaemon.socket, proto.TExec, (&proto.ExecReq{
		Target: "/bin/sh",
		Argv:   []string{"/bin/sh", "-c", "printf still-old"},
	}).Encode())
	if err != nil {
		t.Fatalf("dial after refused candidate: %v", err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var out strings.Builder
	for {
		f, err := proto.ReadFrame(c)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if f.Type == proto.TStdout {
			out.Write(f.Payload)
		}
		if f.Type == proto.TExit {
			if proto.ParseExit(f.Payload) != 0 {
				t.Fatal("old entry command failed")
			}
			break
		}
	}
	c.Close()
	if out.String() != "still-old" {
		t.Fatalf("old entry output = %q", out.String())
	}

	candidate := candidateArtifact(t, dir)
	resp, err = daemon.SendControl(oldDaemon.ctl, daemon.ControlRequest{Op: "upgrade", Candidate: candidate})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Attempt == nil {
		t.Fatalf("retry upgrade response = %+v", resp)
	}
	waitQuery(t, oldDaemon.ctl, resp.Attempt.ID, "old generation exited", func(r daemon.ControlResponse) bool {
		return r.Attempt.OldExited && r.Attempt.Phase == daemon.PhaseCompleted
	})
	// Zero old connections: the old generation exits immediately after transfer,
	// and its expiry must not unlink or close the candidate's entry.
	if _, err := os.Stat(oldDaemon.socket); err != nil {
		t.Fatalf("socket path disappeared after old exit: %v", err)
	}
	c2, err := dialRequest(t, oldDaemon.socket, proto.TExec, (&proto.ExecReq{
		Target: "/bin/true",
		Argv:   []string{"/bin/true"},
	}).Encode())
	if err != nil {
		t.Fatalf("dial after retry handover: %v", err)
	}
	c2.Close()
}

func TestLiveUpgrade__SecondInstanceAndConcurrentUpgradeRefused(t *testing.T) {
	dir, err := os.MkdirTemp("", "rsbxdreal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	oldDaemon := startRealDaemon(t, dir)
	trigger := filepath.Join(dir, "trigger")
	session := startControlledSession(t, oldDaemon.socket, trigger)
	defer session.conn.Close()

	candidate := candidateArtifact(t, dir)
	resp, err := daemon.SendControl(oldDaemon.ctl, daemon.ControlRequest{Op: "upgrade", Candidate: candidate})
	if err != nil || !resp.OK {
		t.Fatalf("first upgrade = %+v, %v", resp, err)
	}
	attempt := resp.Attempt.ID
	waitQuery(t, oldDaemon.ctl, attempt, "draining", func(r daemon.ControlResponse) bool {
		return r.Attempt.Phase == daemon.PhaseDraining
	})

	// A second upgrade against the draining entry is refused as busy, both by
	// the management entry and by a plain second instance on the same socket.
	second, err := daemon.SendControl(oldDaemon.ctl, daemon.ControlRequest{Op: "upgrade", Candidate: candidate})
	if err != nil {
		t.Fatal(err)
	}
	if second.OK || !strings.Contains(second.Error, "entry busy") {
		t.Fatalf("second upgrade = %+v, want busy refusal", second)
	}
	plain := rsbxTestDaemonHelper(context.Background(), t, "serve", "RSBX_TEST_RSBXD_SOCKET="+oldDaemon.socket)
	plain.Dir = dir
	plainOut, plainErr := plain.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(plainErr, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("plain second instance not refused: %v: %s", plainErr, plainOut)
	}
	if !strings.Contains(string(plainOut), "another rsbxd already serves this socket") {
		t.Fatalf("second instance refusal = %q", plainOut)
	}

	session.finish(t, trigger)
	session.conn.Close()
	waitExit(t, oldDaemon, "old generation")
}

func TestLiveUpgrade__PreparePhaseRefusesSecondUpgradeAndSecondInstance(t *testing.T) {
	dir, err := os.MkdirTemp("", "rsbxdprepare")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	gatePath := filepath.Join(dir, "candidate-gate")
	t.Setenv("RSBX_TEST_RSBXD_CANDIDATE_GATE", gatePath)
	oldDaemon := startRealDaemon(t, dir)
	trigger := filepath.Join(dir, "trigger")
	session := startControlledSession(t, oldDaemon.socket, trigger)
	defer session.conn.Close()

	candidate := candidateArtifact(t, dir)
	resp, err := daemon.SendControl(oldDaemon.ctl, daemon.ControlRequest{Op: "upgrade", Candidate: candidate})
	if err != nil || !resp.OK || resp.Attempt == nil {
		t.Fatalf("first upgrade = %+v, %v", resp, err)
	}
	attempt := resp.Attempt.ID
	// The candidate wrapper wrote its pid and is waiting at the gate, so the
	// attempt stays in the prepare phase until released.
	waitPIDFile(t, oldDaemon.pidfile)
	waitQuery(t, oldDaemon.ctl, attempt, "preparing", func(r daemon.ControlResponse) bool {
		return r.Attempt.Phase == daemon.PhasePreparing && !r.Attempt.CandidateReady && r.Attempt.TransferPoint == 0
	})
	second, err := daemon.SendControl(oldDaemon.ctl, daemon.ControlRequest{Op: "upgrade", Candidate: candidate})
	if err != nil {
		t.Fatal(err)
	}
	if second.OK || !strings.Contains(second.Error, "entry busy") {
		t.Fatalf("second upgrade during prepare = %+v, want busy", second)
	}
	plain := rsbxTestDaemonHelper(context.Background(), t, "serve", "RSBX_TEST_RSBXD_SOCKET="+oldDaemon.socket)
	plain.Dir = dir
	plainOut, plainErr := plain.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(plainErr, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("plain second instance during prepare not refused: %v: %s", plainErr, plainOut)
	}
	if !strings.Contains(string(plainOut), "another rsbxd already serves this socket") {
		t.Fatalf("second instance refusal during prepare = %q", plainOut)
	}
	duringPrepare, err := dialRequest(t, oldDaemon.socket, proto.TExec, (&proto.ExecReq{
		Target: "/bin/sh",
		Argv:   []string{"/bin/sh", "-c", "printf during-prepare"},
	}).Encode())
	if err != nil {
		t.Fatalf("old generation stopped accepting during prepare: %v", err)
	}
	if out, code := readExecResult(t, duringPrepare); out != "during-prepare" || code != 0 {
		t.Fatalf("old command during prepare = %q, %d", out, code)
	}
	duringPrepare.Close()

	if err := os.WriteFile(gatePath, []byte("go"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitQuery(t, oldDaemon.ctl, attempt, "draining", func(r daemon.ControlResponse) bool {
		return r.Attempt.Phase == daemon.PhaseDraining && r.Attempt.ReceiverAccepting && r.Attempt.OldUnsettled == 1
	})
	second, err = daemon.SendControl(oldDaemon.ctl, daemon.ControlRequest{Op: "upgrade", Candidate: candidate})
	if err != nil {
		t.Fatal(err)
	}
	if second.OK || !strings.Contains(second.Error, "entry busy") {
		t.Fatalf("second upgrade during drain = %+v, want busy", second)
	}
	plain = rsbxTestDaemonHelper(context.Background(), t, "serve", "RSBX_TEST_RSBXD_SOCKET="+oldDaemon.socket)
	plain.Dir = dir
	plainOut, plainErr = plain.CombinedOutput()
	if !errors.As(plainErr, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("plain second instance during drain not refused: %v: %s", plainErr, plainOut)
	}
	if !strings.Contains(string(plainOut), "another rsbxd already serves this socket") {
		t.Fatalf("second instance refusal during drain = %q", plainOut)
	}

	session.finish(t, trigger)
	session.conn.Close()
	waitExit(t, oldDaemon, "old generation")
}

func TestLiveUpgrade__ReceiverFailureAfterOldExitIsReported(t *testing.T) {
	dir, err := os.MkdirTemp("", "rsbxdafter")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	oldDaemon := startRealDaemon(t, dir)
	candidate := candidateArtifact(t, dir)

	// No old connections: the old generation exits after transfer, and the
	// candidate confirms receiving and takes over the management entry.
	resp, err := daemon.SendControl(oldDaemon.ctl, daemon.ControlRequest{Op: "upgrade", Candidate: candidate})
	if err != nil || !resp.OK || resp.Attempt == nil {
		t.Fatalf("upgrade = %+v, %v", resp, err)
	}
	attempt := resp.Attempt.ID
	waitQuery(t, oldDaemon.ctl, attempt, "completed after zero old connections", func(r daemon.ControlResponse) bool {
		return r.Attempt.OldExited && r.Attempt.Phase == daemon.PhaseCompleted && r.Attempt.ReceiverAccepting
	})
	waitExit(t, oldDaemon, "old generation")
	candPid := waitPIDFile(t, oldDaemon.pidfile)
	serving := waitQuery(t, oldDaemon.ctl, attempt, "candidate serving the entry", func(r daemon.ControlResponse) bool {
		return r.Attempt.ReceiverGeneration == r.Attempt.CandidateGeneration && r.Attempt.ReceiverAccepting
	})
	if serving.Attempt.Phase != daemon.PhaseCompleted || !serving.Attempt.OldExited {
		t.Fatalf("serving attempt = %+v", serving.Attempt)
	}

	if err := syscall.Kill(candPid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	waitProcessGone(t, candPid, "candidate receiver")
	// With old gone and the receiver dead, the durable record must reconcile to
	// a failed entry instead of continuing to report completion.
	done, err := daemon.LoadAttempt(oldDaemon.socket, attempt)
	if err != nil {
		t.Fatal(err)
	}
	if done.Phase != daemon.PhaseFailed || done.FailureStage != "receiver" ||
		done.ReceiverGeneration != daemon.ReceiverNone || !done.OldExited || done.ReceiverAccepting {
		t.Fatalf("record after receiver exit post old exit = %+v, want receiver failure", done)
	}
	if c, err := dialUnix(oldDaemon.socket); err == nil {
		c.Close()
		t.Fatal("entry remained reachable after the receiver exited")
	}

	// A fresh sole receiver can restore the entry under the operator's control.
	_ = os.Remove(oldDaemon.pidfile)
	recovered := startRealDaemon(t, dir)
	c, err := dialRequest(t, recovered.socket, proto.TExec, (&proto.ExecReq{
		Target: "/bin/sh",
		Argv:   []string{"/bin/sh", "-c", "printf restored"},
	}).Encode())
	if err != nil {
		t.Fatalf("dial restored receiver: %v", err)
	}
	defer c.Close()
	if out, code := readExecResult(t, c); out != "restored" || code != 0 {
		t.Fatalf("restored receiver = %q, %d", out, code)
	}
}

func TestLiveUpgrade__ReceiverFailureLeavesEntryDownAndOldDoesNotReclaim(t *testing.T) {
	dir, err := os.MkdirTemp("", "rsbxdreal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	oldDaemon := startRealDaemon(t, dir)
	trigger := filepath.Join(dir, "trigger")
	session := startControlledSession(t, oldDaemon.socket, trigger)
	defer session.conn.Close()

	candidate := candidateArtifact(t, dir)
	resp, err := daemon.SendControl(oldDaemon.ctl, daemon.ControlRequest{Op: "upgrade", Candidate: candidate})
	if err != nil || !resp.OK {
		t.Fatalf("upgrade = %+v, %v", resp, err)
	}
	attempt := resp.Attempt.ID
	waitQuery(t, oldDaemon.ctl, attempt, "draining", func(r daemon.ControlResponse) bool {
		return r.Attempt.Phase == daemon.PhaseDraining && r.Attempt.ReceiverAccepting
	})

	// The candidate is a separate process; kill it to simulate the new
	// receiver crashing while old still drains.
	pid, ok := readPIDFile(oldDaemon.pidfile)
	if !ok {
		t.Fatal("candidate pid file never appeared")
	}
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	failed := waitQuery(t, oldDaemon.ctl, attempt, "receiver failure", func(r daemon.ControlResponse) bool {
		return r.Attempt.Phase == daemon.PhaseFailed
	})
	if failed.Attempt.ReceiverGeneration != daemon.ReceiverNone || failed.Attempt.FailureStage != "receiver" {
		t.Fatalf("receiver failure record = %+v", failed.Attempt)
	}
	if _, err := dialRequest(t, oldDaemon.socket, proto.TExec, (&proto.ExecReq{
		Target: "/bin/true", Argv: []string{"/bin/true"},
	}).Encode()); err == nil {
		t.Fatal("old generation took back the entry after the receiver exited")
	} else {
		_ = err
	}
	// The old generation keeps its existing session and finishes draining.
	if got := session.finish(t, trigger); !strings.Contains(got, "second") {
		t.Fatalf("old session after receiver failure = %q", got)
	}
	session.conn.Close()
	waitExit(t, oldDaemon, "old generation")
	// With the receiver dead and the old generation gone, the result is still
	// readable from the durable record without resurrecting a receiver.
	done, err := daemon.LoadAttempt(oldDaemon.socket, attempt)
	if err != nil {
		t.Fatal(err)
	}
	if done.Phase != daemon.PhaseFailed || !done.OldExited || done.ReceiverGeneration != daemon.ReceiverNone {
		t.Fatalf("completed after receiver failure = %+v", done)
	}
	// A fresh sole receiver can bind the same entry once the old generation is
	// gone; the old generation did not keep the reservation it gave up.
	_ = os.Remove(oldDaemon.pidfile)
	recovered := startRealDaemon(t, dir)
	c, err := dialRequest(t, recovered.socket, proto.TExec, (&proto.ExecReq{
		Target: "/bin/true", Argv: []string{"/bin/true"},
	}).Encode())
	if err != nil {
		t.Fatalf("dial restored receiver: %v", err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		f, err := proto.ReadFrame(c)
		if err != nil {
			t.Fatalf("restored receiver read: %v", err)
		}
		if f.Type == proto.TExit {
			if proto.ParseExit(f.Payload) != 0 {
				t.Fatal("restored receiver command failed")
			}
			break
		}
	}
}

func readPIDFile(path string) (int, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	pid := 0
	for _, ch := range strings.TrimSpace(string(raw)) {
		if ch < '0' || ch > '9' {
			break
		}
		pid = pid*10 + int(ch-'0')
	}
	if pid == 0 {
		return 0, false
	}
	return pid, true
}

func TestLiveUpgrade__WaitTimeoutAndForceReclaimsOnlyOldGeneration(t *testing.T) {
	dir, err := os.MkdirTemp("", "rsbxdreal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	oldDaemon := startRealDaemon(t, dir)
	candidate := candidateArtifact(t, dir)

	// The old generation holds an idle filesystem session with an open handle
	// and a flock on a real file, plus an in-flight command whose child and
	// grandchild share its process group.
	lockPath := filepath.Join(dir, "held.lock")
	oldFx := openFxSession(t, oldDaemon.socket, "old-idle-session")
	defer oldFx.close()
	if stat := oldFx.call(&proto.FxReq{Op: proto.FxStat, Path: dir}); stat.Kind != proto.KStat {
		t.Fatalf("pre-upgrade FxStat kind=%d err=%q errno=%d", stat.Kind, stat.Err, stat.Errno)
	}
	lockHandle := oldFx.open(lockPath, uint32(syscall.O_RDWR|syscall.O_CREAT), 0o600)
	if lock := oldFx.call(&proto.FxReq{Op: proto.FxSetlk, Handle: lockHandle, LkFlags: 1,
		Lock: &proto.LockInfo{Typ: 1, Start: 0, End: ^uint64(0)}}); lock.Kind != proto.KOk {
		t.Fatalf("pre-upgrade flock kind=%d err=%q errno=%d", lock.Kind, lock.Err, lock.Errno)
	}

	childPID := filepath.Join(dir, "force-child.pid")
	grandPID := filepath.Join(dir, "force-grand.pid")
	inner := fmt.Sprintf(`echo $$ > "%s"; while true; do sleep 0.05; done`, grandPID)
	script := fmt.Sprintf(`echo $$ > "%s"; sh -c '%s' & printf force-command-ready; while true; do printf old-tick; sleep 0.05; done`,
		childPID, inner)
	oldCmd := startScriptExec(t, oldDaemon.socket, "old-command-session", script)
	defer oldCmd.Close()
	readExecUntilMarker(t, oldCmd, "force-command-ready")
	childPid := waitPIDFile(t, childPID)
	grandPid := waitPIDFile(t, grandPID)

	resp, err := daemon.SendControl(oldDaemon.ctl, daemon.ControlRequest{Op: "upgrade", Candidate: candidate})
	if err != nil || !resp.OK || resp.Attempt == nil {
		t.Fatalf("upgrade = %+v, %v", resp, err)
	}
	attempt := resp.Attempt.ID
	draining := waitQuery(t, oldDaemon.ctl, attempt, "draining with two old connections", func(r daemon.ControlResponse) bool {
		return r.Attempt.Phase == daemon.PhaseDraining && r.Attempt.ReceiverAccepting && r.Attempt.OldUnsettled == 2
	})
	select {
	case <-oldDaemon.exited:
		t.Fatal("old generation exited while its idle and command connections were open")
	default:
	}

	newTrigger := filepath.Join(dir, "new-trigger")
	newSession := startMarkedSession(t, oldDaemon.socket, "new-session", newTrigger)
	defer newSession.conn.Close()

	one := 1
	waited, err := daemon.SendControl(oldDaemon.ctl, daemon.ControlRequest{Op: "wait", Attempt: attempt, TimeoutSeconds: &one})
	if err != nil {
		t.Fatal(err)
	}
	if !waited.OK || waited.Status != "drain_timeout" || waited.Attempt == nil {
		t.Fatalf("wait timeout = %+v", waited)
	}
	if waited.Attempt.OldUnsettled != 2 || waited.Attempt.Phase != daemon.PhaseDraining ||
		waited.Attempt.ReceiverGeneration != draining.Attempt.ReceiverGeneration {
		t.Fatalf("wait timeout attempt = %+v", waited.Attempt)
	}
	// The wait timeout itself ends the wait only: the old idle session still
	// answers, the old command keeps delivering output, and its processes stay
	// alive until an authorized force drain.
	if stat := oldFx.call(&proto.FxReq{Op: proto.FxStat, Path: dir}); stat.Kind != proto.KStat {
		t.Fatalf("old idle session after wait timeout kind=%d err=%q errno=%d", stat.Kind, stat.Err, stat.Errno)
	}
	_ = oldCmd.SetReadDeadline(time.Now().Add(2 * time.Second))
	tick, err := proto.ReadFrame(oldCmd)
	if err != nil || tick.Type != proto.TStdout {
		t.Fatalf("old in-flight command after wait timeout: frame=%#x err=%v", tick.Type, err)
	}
	_ = oldCmd.SetReadDeadline(time.Time{})
	for _, pid := range []int{childPid, grandPid} {
		if err := syscall.Kill(pid, 0); err != nil {
			t.Fatalf("old command process %d not alive after wait timeout: %v", pid, err)
		}
	}
	select {
	case <-oldDaemon.exited:
		t.Fatal("wait timeout retired the old generation")
	default:
	}

	before := controlQuery(t, oldDaemon.ctl, attempt)
	wrong, err := daemon.SendControl(oldDaemon.ctl, daemon.ControlRequest{
		Op: "force", Attempt: attempt, Generation: draining.Attempt.ReceiverGeneration,
	})
	if err != nil {
		t.Fatal(err)
	}
	if wrong.OK || !strings.Contains(wrong.Error, "current receiver") {
		t.Fatalf("force on receiver = %+v", wrong)
	}
	stale, err := daemon.SendControl(oldDaemon.ctl, daemon.ControlRequest{Op: "force", Attempt: attempt, Generation: "g-old-stale"})
	if err != nil {
		t.Fatal(err)
	}
	if stale.OK || !strings.Contains(stale.Error, "not the draining old generation") {
		t.Fatalf("force on stale generation = %+v", stale)
	}
	afterRejects := controlQuery(t, oldDaemon.ctl, attempt)
	if before.Attempt.Phase != afterRejects.Attempt.Phase ||
		before.Attempt.ReceiverGeneration != afterRejects.Attempt.ReceiverGeneration ||
		before.Attempt.TransferPoint != afterRejects.Attempt.TransferPoint ||
		before.Attempt.Forced != afterRejects.Attempt.Forced ||
		before.Attempt.OldExited != afterRejects.Attempt.OldExited ||
		before.Attempt.EndMethod != afterRejects.Attempt.EndMethod ||
		before.Attempt.AcceptStopped != afterRejects.Attempt.AcceptStopped {
		t.Fatalf("refused force changed the attempt state: before=%+v after=%+v", before.Attempt, afterRejects.Attempt)
	}
	if afterRejects.Attempt.Forced || afterRejects.Attempt.OldExited || afterRejects.Attempt.EndMethod != "" {
		t.Fatalf("refused force mutated the attempt: %+v", afterRejects.Attempt)
	}
	if stat := oldFx.call(&proto.FxReq{Op: proto.FxStat, Path: dir}); stat.Kind != proto.KStat {
		t.Fatalf("old idle session after refused force kind=%d err=%q errno=%d", stat.Kind, stat.Err, stat.Errno)
	}
	if err := syscall.Kill(childPid, 0); err != nil {
		t.Fatalf("refused force terminated the old command child: %v", err)
	}
	select {
	case <-oldDaemon.exited:
		t.Fatal("refused force retired the old generation")
	default:
	}

	forced, err := daemon.SendControl(oldDaemon.ctl, daemon.ControlRequest{
		Op: "force", Attempt: attempt, Generation: draining.Attempt.SourceGeneration,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !forced.OK || forced.Status != "forced" || forced.Attempt == nil {
		t.Fatalf("force response = %+v", forced)
	}
	if forced.Attempt.EndMethod != daemon.EndForced || !forced.Attempt.OldExited ||
		forced.Attempt.ReceiverGeneration != draining.Attempt.ReceiverGeneration || !forced.Attempt.ReceiverAccepting {
		t.Fatalf("forced attempt = %+v", forced.Attempt)
	}
	waitExit(t, oldDaemon, "old generation")

	// Both old connections observe a real disconnect, not a test-side deadline.
	waitRealDisconnect(t, oldFx.conn, "old idle filesystem connection")
	waitRealDisconnect(t, oldCmd, "old in-flight command connection")
	waitProcessGone(t, childPid, "old command child")
	waitProcessGone(t, grandPid, "old command grandchild")

	// The resource the old session held is released for a new receiver.
	checkFx := openFxSession(t, oldDaemon.socket, "force-reclaim-check")
	defer checkFx.close()
	checkHandle := checkFx.open(lockPath, uint32(syscall.O_RDWR|syscall.O_CREAT), 0o600)
	if lock := checkFx.call(&proto.FxReq{Op: proto.FxSetlk, Handle: checkHandle, LkFlags: 1,
		Lock: &proto.LockInfo{Typ: 1, Start: 0, End: ^uint64(0)}}); lock.Kind != proto.KOk {
		t.Fatalf("forced drain did not release the old session lock: kind=%d err=%q errno=%d", lock.Kind, lock.Err, lock.Errno)
	}

	// The new generation's session and later connections keep working.
	if got := newSession.finish(t, newTrigger); !strings.Contains(got, "end-marker") {
		t.Fatalf("new generation session after force = %q", got)
	}
	after, err := dialRequest(t, oldDaemon.socket, proto.TExec, (&proto.ExecReq{
		Target: "/bin/sh",
		Argv:   []string{"/bin/sh", "-c", "printf after-force"},
	}).Encode())
	if err != nil {
		t.Fatalf("new connection after force: %v", err)
	}
	defer after.Close()
	out, code := readExecResult(t, after)
	if out != "after-force" || code != 0 {
		t.Fatalf("new connection after force = %q, %d", out, code)
	}
}

func TestManagementCLI__RoutesOperationsThroughControlEntry(t *testing.T) {
	dir, err := os.MkdirTemp("", "rsbxdcli")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ctl := filepath.Join(dir, "tcp.ctl")
	stop, err := daemon.StartTCPControl(ctl, "v", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = devnull, devnull
	defer func() {
		os.Stdout, os.Stderr = oldOut, oldErr
		devnull.Close()
	}()

	if handled, code := runManagement("", "", managementFlags{}); handled || code != 0 {
		t.Fatalf("ordinary start handled=%v code=%d", handled, code)
	}
	if handled, code := runManagement("", "", managementFlags{querySet: true, query: "latest"}); !handled || code != 2 {
		t.Fatalf("query without control entry handled=%v code=%d", handled, code)
	}
	if handled, code := runManagement("", ctl, managementFlags{upgradeSet: true, upgrade: "/abs/x"}); !handled || code != 1 {
		t.Fatalf("TCP upgrade handled=%v code=%d", handled, code)
	}
	if handled, code := runManagement("", ctl, managementFlags{querySet: true, query: "latest"}); !handled || code != 1 {
		t.Fatalf("query handled=%v code=%d", handled, code)
	}
	if handled, code := runManagement("", ctl, managementFlags{waitSet: true, wait: "latest"}); !handled || code != 1 {
		t.Fatalf("wait handled=%v code=%d", handled, code)
	}
	if handled, code := runManagement("", ctl, managementFlags{forceSet: true, force: "g1"}); !handled || code != 1 {
		t.Fatalf("force handled=%v code=%d", handled, code)
	}
	if handled, code := runManagement("", ctl, managementFlags{waitSet: true, wait: "latest", waitSeconds: -1}); !handled || code != 2 {
		t.Fatalf("negative wait handled=%v code=%d", handled, code)
	}
}
