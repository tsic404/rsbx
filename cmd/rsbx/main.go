// Command rsbx gives the caller a shell whose stdout, filesystem and child
// processes live on the daemon — except the programs listed in local.allow.
//
// The first thing main does is check whether this process was started as the
// sandbox launcher. That path exits into the entry program and never reaches
// the flag package, so the internal launch flag cannot collide with any
// user-visible option.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"rsbx/internal/config"
	"rsbx/internal/proto"
	"rsbx/internal/sandbox"
)

// installGoroutineDump writes every goroutine's stack to the file named by
// RSBX_STACK_FILE when SIGUSR2 arrives. It has to be a file: the stalled
// session holds the mount, so its own stderr may be unreadable by the time the
// dump is wanted, and the caller that needs it is outside the sandbox.
func installGoroutineDump() {
	path := os.Getenv("RSBX_STACK_FILE")
	if path == "" {
		return
	}
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, syscall.SIGUSR2)
	go func() {
		for range sigc {
			buf := make([]byte, 4<<20)
			n := runtime.Stack(buf, true)
			f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				continue
			}
			f.Write(buf[:n])
			f.Close()
		}
	}()
}

// version is injected at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if sandbox.MaybeRunFilesystem() || sandbox.MaybeRunLauncher() {
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "check" {
		os.Exit(runCheck(os.Args[2:]))
	}
	installGoroutineDump()
	os.Exit(runCLI())
}

// runCheck implements the read-only C-30 preflight. The JSON document is the
// only output; the exit status reports whether errors is empty.
func runCheck(args []string) int {
	return runCheckTo(args, os.Stdout, os.Stderr)
}

func runCheckTo(args []string, stdout, stderr io.Writer) int {
	set := flag.NewFlagSet("check", flag.ContinueOnError)
	set.SetOutput(stderr)
	cfgPath := set.String("config", "", "configuration file (default ~/.rsbx/config.toml)")
	if err := set.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if set.NArg() > 0 {
		fmt.Fprintf(stderr, "rsbx: check: unexpected argument %q\n", set.Arg(0))
		return 2
	}
	path := *cfgPath
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(stderr, "rsbx: %v\n", err)
			return 1
		}
		path = filepath.Join(home, ".rsbx", "config.toml")
	}
	res := sandbox.Check(path)
	out, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "rsbx: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(out))
	if len(res.Errors) > 0 {
		return 1
	}
	return 0
}

// runCLI owns a session until cleanup has completed. Returning, rather than
// exiting inside setup paths, makes every error release its owned resources.
func runCLI() (code int) {
	var (
		cfgPath = flag.String("config", "", "configuration file (default ~/.rsbx/config.toml)")
		noMount = flag.Bool("no-mount", false, "print the computed plan and exit")
		serve   = flag.Bool("serve", false, "serve a session filesystem until interrupted")
		showVer = flag.Bool("version", false, "print the version and exit")
		wsPath  = flag.String("workspace", "", "absolute task-workspace path in the daemon's tree; the session starts there")
		wsSeed  = flag.String("workspace-seed", "", "local directory whose own content initializes the workspace")
	)
	flag.Parse()
	if *showVer {
		fmt.Println("rsbx", version)
		return 0
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(sigc)
	go func() {
		select {
		case sig := <-sigc:
			cancel(interrupted{sig.(syscall.Signal)})
		case <-ctx.Done():
		}
	}()
	exe, err := os.Executable()
	if err != nil {
		return report(err)
	}
	exeDir, err := filepath.EvalSymlinks(filepath.Dir(exe))
	if err != nil {
		return report(fmt.Errorf("resolve helper directory: %w", err))
	}
	path := *cfgPath
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return report(err)
		}
		path = filepath.Join(home, ".rsbx", "config.toml")
	}
	cfg, err := config.Load(path)
	if err != nil {
		return report(fmt.Errorf("%s: %w", path, err))
	}
	plan, err := sandbox.Prepare(cfg, exeDir)
	if err != nil {
		return report(err)
	}
	if *wsPath != "" || *wsSeed != "" {
		if *wsSeed != "" && *wsPath == "" {
			return report(fmt.Errorf("-workspace-seed requires -workspace: the seed is written into a directory in the daemon's tree"))
		}
		if err := plan.SetWorkspace(*wsPath, *wsSeed); err != nil {
			return report(err)
		}
	}
	defer func() { code = finishSession(code, plan.Close) }()
	if *noMount {
		fmt.Print(plan.Explain())
		return 0
	}
	// Probe outside FUSE on the controller's own connection. The goroutine
	// captures this Plan's connection once: Close nils Plan.Remote, so a read
	// of the field from another goroutine races with cleanup.
	remote := plan.Remote
	probe := make(chan error, 1)
	go func() {
		_, err := remote.Do(&proto.FxReq{Op: proto.FxStat, Path: "/"})
		probe <- err
	}()
	select {
	case err := <-probe:
		if err != nil {
			return report(fmt.Errorf("daemon unreachable (%s): %w", cfg.Daemon.EffectiveEndpoint(), err))
		}
		// The daemon answered; startup diagnostics can now be checked
		// without hiding a transport failure.
		for _, warning := range plan.StartupDiagnostics(ctx) {
			fmt.Fprintf(os.Stderr, "rsbx: %s\n", warning)
		}
	case <-ctx.Done():
		if err := remote.Close(); err != nil {
			_ = report(fmt.Errorf("close session connection: %w", err))
		}
		return interruptedExit(plan, ctx)
	}
	// The workspace is established in the daemon's tree before the mount and
	// before any process starts: its initial material travels through the
	// daemon's filesystem channel, and a missing start directory fails the
	// session here instead of being replaced by another one.
	if err := plan.EnsureWorkspace(ctx); err != nil {
		if ctx.Err() != nil {
			// Cancellation owns this outcome; the phase already released the
			// connection, so a daemon that stopped answering cannot hold the
			// start open.
			return interruptedExit(plan, ctx)
		}
		return report(err)
	}
	if err := plan.StartFilesystem(ctx); err != nil {
		if ctx.Err() != nil {
			// StartFilesystem already released the session. A bare
			// cancellation is the expected outcome; a cleanup or worker fault
			// joined alongside it must still be reported.
			if err != ctx.Err() {
				_ = report(fmt.Errorf("start session filesystem: %w", err))
			}
			return interruptedExit(plan, ctx)
		}
		return report(err)
	}
	if *serve {
		select {
		case <-ctx.Done():
			return interruptedExit(plan, ctx)
		case <-plan.FilesystemDone():
			return report(fmt.Errorf("filesystem worker exited during the session"))
		}
	}
	argv := flag.Args()
	if len(argv) == 0 {
		argv = []string{cfg.Local.Entry}
	}
	type result struct {
		code int
		err  error
	}
	finished := make(chan result, 1)
	// cancelled records a cancel seen before the launcher reported its result:
	// the input decision then waits for the launcher, which alone knows whether
	// the entry had taken the terminal and whether a final handback result
	// already fixed the outcome.
	cancelled := false
	go func() {
		code, err := plan.Run(ctx, argv)
		finished <- result{code, err}
	}()
	select {
	case r := <-finished:
		if plan.HandbackFinalDecided() {
			return r.code
		}
		if r.err != nil {
			// The launcher can return because the session was cancelled, not
			// because it failed. Cancellation owns that outcome whichever
			// branch of this select observes it first, so an establishment
			// interrupt always ends in 130 and never as a plain failure.
			if ctx.Err() != nil {
				return interruptedExit(plan, ctx)
			}
			return report(r.err)
		}
		return r.code
	case <-ctx.Done():
		// The discard waits for the launcher: only it knows whether the entry
		// had already taken the terminal when this cancel arrived.
		code = interruptedCode(ctx)
		cancelled = true
	case <-plan.FilesystemDone():
		cancel(fmt.Errorf("filesystem worker exited during the session"))
		code = report(context.Cause(ctx))
	}
	// Release this session's own RPC waits before joining the launcher: a
	// handler blocked on the daemon keeps the mount busy, so waiting for the
	// launcher first could hang. Errors are reported once by the deferred
	// Close, which owns the same connection and the same worker.
	_ = plan.Remote.Close()
	_ = plan.StopFilesystem()
	if cancelled {
		// A cancel that raced a failure or timeout keeps the final 125 and
		// completes the launcher's C-17 cleanup before the client exits; only
		// an ordinary cancelled start discards its input (M-3:73).
		return plan.ResolveCancelledLaunch(func() int {
			return (<-finished).code
		}, code)
	}
	select {
	case <-finished:
	case <-time.After(8 * time.Second):
		_ = report(fmt.Errorf("launcher did not finish session shutdown"))
		// A stalled join is a shutdown fault, but it must not replace a
		// status that already carries a terminating signal.
		if code == 0 {
			code = 1
		}
	}
	return code
}

type interrupted struct{ signal syscall.Signal }

func (e interrupted) Error() string { return e.signal.String() }

func interruptedCode(ctx context.Context) int {
	if sig, ok := context.Cause(ctx).(interrupted); ok {
		return 128 + int(sig.signal)
	}
	return 1
}

// interruptedExit is the controller's terminal-aware cancel outcome. Input
// typed before the entry took the terminal belongs to the cancelled start and
// must not reach this entry or a session started later. The launcher has
// already recorded whether the entry held it: a launcher that merely took the
// foreground back before reporting is not a cancelled start.
func interruptedExit(plan *sandbox.Plan, ctx context.Context) int {
	plan.DiscardStartInput()
	return interruptedCode(ctx)
}

// finishSession releases the session after the entry has ended and returns the
// caller-visible status. A cleanup fault is still reported on stderr, but it
// never replaces an entry status that has already been decided: the frozen
// result is the entry's own exit state once the handback has succeeded.
func finishSession(code int, release func() error) int {
	if err := release(); err != nil {
		_ = report(fmt.Errorf("session cleanup: %w", err))
	}
	return code
}

func report(err error) int {
	fmt.Fprintln(os.Stderr, "rsbx:", err)
	return 1
}
