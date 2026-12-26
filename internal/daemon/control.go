package daemon

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// ControlRequest is one restricted management operation. The control entry is
// a local Unix socket; nothing here is reachable through the session protocol.
type ControlRequest struct {
	Op             string `json:"op"`
	Candidate      string `json:"candidate,omitempty"`
	Attempt        string `json:"attempt,omitempty"`
	Generation     string `json:"generation,omitempty"`
	TimeoutSeconds *int   `json:"timeout_seconds,omitempty"`
}

// ControlResponse carries the attempt record where one exists. Status is a
// short phase or wait result; Error is set only when OK is false.
type ControlResponse struct {
	OK      bool            `json:"ok"`
	Error   string          `json:"error,omitempty"`
	Status  string          `json:"status,omitempty"`
	Attempt *UpgradeAttempt `json:"attempt,omitempty"`
}

type controlServer struct {
	path   string
	uid    uint32
	handle func(ControlRequest) ControlResponse
	logf   func(string, ...any)
	ln     net.Listener
	wg     sync.WaitGroup
}

func newControlServer(path string, uid uint32, handle func(ControlRequest) ControlResponse, logf func(string, ...any)) *controlServer {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &controlServer{path: path, uid: uid, handle: handle, logf: logf}
}

func (c *controlServer) listen() error {
	if err := os.Remove(c.path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove stale control socket %s: %w", c.path, err)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: c.path, Net: "unix"})
	if err != nil {
		return err
	}
	// A successor generation takes over the management entry after this one
	// exits; closing must not remove the path it is binding.
	ln.SetUnlinkOnClose(false)
	if err := os.Chmod(c.path, 0o600); err != nil {
		ln.Close()
		return err
	}
	c.ln = ln
	return nil
}

func (c *controlServer) start() {
	go c.acceptLoop()
}

func (c *controlServer) acceptLoop() {
	for {
		conn, err := c.ln.Accept()
		if err != nil {
			return
		}
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			c.serveConn(conn)
		}()
	}
}

// shutdown stops accepting and waits briefly for handlers that already hold a
// connection. Handlers released by the retire signal finish on their own.
func (c *controlServer) shutdown() {
	if c.ln != nil {
		c.ln.Close()
	}
	done := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

func (c *controlServer) serveConn(conn net.Conn) {
	defer conn.Close()
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return
	}
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return
	}
	var req ControlRequest
	if err := json.NewDecoder(conn).Decode(&req); err != nil {
		writeControlResponse(conn, ControlResponse{OK: false, Error: "invalid control request"})
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	if err := authorizePeer(uc, c.uid); err != nil {
		c.logf("rsbxd: control: rejected peer: %v", err)
		writeControlResponse(conn, ControlResponse{OK: false, Error: "unauthorized"})
		return
	}
	resp := c.handle(req)
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	writeControlResponse(conn, resp)
}

func writeControlResponse(conn net.Conn, resp ControlResponse) {
	_ = json.NewEncoder(conn).Encode(resp)
}

// authorizePeer admits only the instance owner (or root, whose kernel
// privileges already allow it to manage the process). The socket mode alone is
// not the check: peer credentials bind the decision to the connection.
func authorizePeer(conn *net.UnixConn, ownerUID uint32) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var credErr error
	var uid uint32
	if err := raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil {
			credErr = err
			return
		}
		uid = cred.Uid
	}); err != nil {
		return err
	}
	if credErr != nil {
		return credErr
	}
	if uid != ownerUID && uid != 0 {
		return fmt.Errorf("peer uid %d is not the instance owner %d", uid, ownerUID)
	}
	return nil
}

// SendControl sends one request to a running daemon's management entry.
func SendControl(path string, req ControlRequest) (ControlResponse, error) {
	conn, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return ControlResponse{}, err
	}
	defer conn.Close()
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return ControlResponse{}, err
	}
	var resp ControlResponse
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return ControlResponse{}, err
	}
	return resp, nil
}
