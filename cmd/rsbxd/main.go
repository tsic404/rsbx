// Command rsbxd is the daemon: it runs commands and owns the remote tree. Its
// own root is the remote filesystem; there is no -root override and no jail.
package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"rsbx/internal/rpc"
	"time"

	"rsbx/internal/daemon"
)

// version is injected at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	showVer := flag.Bool("version", false, "print the version and exit")
	sock := flag.String("socket", "", "unix socket to listen on (empty = stdio)")
	control := flag.String("control", "", "management socket path (default <socket>.ctl)")
	stdio := flag.Bool("stdio", false, "serve a single session over stdin/stdout")
	listen := flag.String("listen", "", "authenticated TCP address")
	ca := flag.String("tls-ca", "", "client certificate CA")
	cert := flag.String("tls-cert", "", "server certificate")
	key := flag.String("tls-key", "", "server key")
	skipVerify := flag.Bool("tls-skip-verify", false, "local test only")
	probe := flag.Bool("handover-probe", false, "report handover protocol support and exit")
	upgrade := flag.String("upgrade", "", "management: start an upgrade to the absolute candidate executable path")
	upgradeQuery := flag.String("upgrade-query", "", "management: query an attempt id (latest when empty)")
	upgradeWait := flag.String("upgrade-wait", "", "management: wait for an attempt to finish draining")
	upgradeWaitSeconds := flag.Int("upgrade-wait-seconds", 0, "management: optional positive drain wait limit in seconds")
	upgradeForce := flag.String("upgrade-force", "", "management: force-drain the named draining old generation")
	upgradeAttempt := flag.String("upgrade-attempt", "", "management: attempt id for force or wait (latest when empty)")
	flag.Parse()

	if *showVer {
		fmt.Println("rsbxd", version)
		return
	}
	if *probe {
		out, _ := json.Marshal(struct {
			Protocol int    `json:"protocol"`
			Version  string `json:"version"`
		}{daemon.HandoverProtocol, version})
		fmt.Println(string(out))
		return
	}
	flagsSet := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { flagsSet[f.Name] = true })
	if handled, code := runManagement(*sock, *control, managementFlags{
		upgrade: *upgrade, upgradeSet: flagsSet["upgrade"],
		query: *upgradeQuery, querySet: flagsSet["upgrade-query"],
		wait: *upgradeWait, waitSet: flagsSet["upgrade-wait"],
		waitSeconds: *upgradeWaitSeconds, force: *upgradeForce, forceSet: flagsSet["upgrade-force"],
		attempt: *upgradeAttempt,
	}); handled {
		os.Exit(code)
	}

	handoff, isHandoff, err := daemon.HandoffFromEnv()
	if err != nil {
		log.Fatalf("rsbxd: %v", err)
	}
	if isHandoff {
		if *sock == "" || *listen != "" || *stdio {
			log.Fatal("rsbxd: handover candidate requires a Unix socket entry")
		}
		if err := daemon.StartChildReaper(); err != nil {
			log.Fatal(err)
		}
		if err := daemon.RunUnix(daemon.UnixOptions{
			Socket:  *sock,
			Control: *control,
			Version: version,
			Handoff: handoff,
		}); err != nil {
			log.Fatalf("rsbxd: %v", err)
		}
		return
	}

	// A command's descendants can outlive its process group: without a
	// subreaper the daemon never learns they ended, and their exit status
	// stays pending. Claim them before any command can be started.
	if err := daemon.StartChildReaper(); err != nil {
		log.Fatal(err)
	}
	if *listen != "" {
		config, err := rpc.TLSConfig(*ca, *cert, *key, "", true, *skipVerify)
		if err != nil {
			log.Fatal(err)
		}
		if *control != "" {
			stop, err := daemon.StartTCPControl(*control, version, nil)
			if err != nil {
				log.Fatal(err)
			}
			defer stop()
		}
		ln, err := net.Listen("tcp", *listen)
		if err != nil {
			log.Fatal(err)
		}
		srv := &daemon.Server{}
		for {
			raw, err := ln.Accept()
			if err != nil {
				log.Fatal(err)
			}
			go serveTLS(srv, raw, config)
		}
	}

	if *stdio || *sock == "" {
		(&daemon.Server{}).ServeConn(stdioConn{})
		return
	}
	if dir := filepath.Dir(*sock); dir != "" {
		os.MkdirAll(dir, 0o700)
	}
	// One daemon per socket, enforced rather than assumed. The lock is passed
	// to a handover candidate so the reservation survives the old process.
	lock, err := lockInstance(*sock + ".lock")
	if err != nil {
		log.Fatalf("rsbxd: %v", err)
	}
	defer lock.Close()
	if err := daemon.RunUnix(daemon.UnixOptions{
		Socket:   *sock,
		Control:  *control,
		Version:  version,
		LockFile: lock,
	}); err != nil {
		log.Fatalf("rsbxd: %v", err)
	}
}

// serveTLS completes the handshake before serving, and on a refused handshake
// drains what the peer already sent before closing. Closing a socket with
// unread data makes the kernel send RST, which can discard the TLS alert that
// carries the real reason; the peer would then report a reset instead of the
// rejected certificate. Draining keeps the alert deliverable.
func serveTLS(srv *daemon.Server, raw net.Conn, config *tls.Config) {
	conn := tls.Server(raw, config)
	if err := conn.Handshake(); err != nil {
		// The tls.Conn refuses further reads once its handshake failed, so
		// the drain has to happen on the raw socket: unread bytes at close
		// make the kernel answer with RST, which discards the alert.
		raw.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		io.Copy(io.Discard, raw)
		conn.Close()
		return
	}
	srv.ServeConn(conn)
}

// lockInstance takes an exclusive advisory lock so only one daemon serves a
// socket. The lock is released when the process exits, including on a crash,
// because the kernel drops it with the descriptor.
func lockInstance(path string) (*os.File, error) {
	return daemon.LockInstance(path)
}

type managementFlags struct {
	upgrade     string
	upgradeSet  bool
	query       string
	querySet    bool
	wait        string
	waitSet     bool
	waitSeconds int
	force       string
	forceSet    bool
	attempt     string
}

// runManagement executes one restricted management operation from the daemon
// host and reports the decoded result. It returns handled=false for an
// ordinary daemon start.
func runManagement(socket, control string, f managementFlags) (bool, int) {
	if !f.upgradeSet && !f.querySet && !f.waitSet && !f.forceSet {
		return false, 0
	}
	if control == "" && socket != "" {
		control = socket + ".ctl"
	}
	if control == "" {
		fmt.Fprintln(os.Stderr, "management operation requires -socket or -control")
		return true, 2
	}
	req := daemon.ControlRequest{Candidate: f.upgrade, Attempt: f.attempt}
	switch {
	case f.upgradeSet:
		req.Op = "upgrade"
		req.Candidate = f.upgrade
	case f.waitSet:
		req.Op = "wait"
		if req.Attempt == "" {
			req.Attempt = f.wait
		}
		if f.waitSeconds < 0 {
			fmt.Fprintln(os.Stderr, "upgrade-wait-seconds must be positive")
			return true, 2
		}
		if f.waitSeconds > 0 {
			n := f.waitSeconds
			req.TimeoutSeconds = &n
		}
	case f.forceSet:
		req.Op = "force"
		req.Generation = f.force
	default:
		req.Op = "query"
		if req.Attempt == "" {
			req.Attempt = f.query
		}
	}
	if req.Attempt == "latest" {
		req.Attempt = ""
	}
	resp, err := daemon.SendControl(control, req)
	if err != nil {
		if req.Op == "query" && socket != "" {
			if a, rerr := daemon.LoadAttempt(socket, req.Attempt); rerr == nil {
				out, _ := json.Marshal(daemon.ControlResponse{OK: true, Status: a.Phase, Attempt: a})
				fmt.Println(string(out))
				return true, 0
			}
		}
		fmt.Fprintf(os.Stderr, "management control: %v\n", err)
		return true, 1
	}
	out, _ := json.Marshal(resp)
	fmt.Println(string(out))
	if !resp.OK {
		return true, 1
	}
	return true, 0
}
