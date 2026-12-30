//go:build linux

package sandbox

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"rsbx/internal/config"
	"rsbx/internal/paths"
	"rsbx/internal/policy"
	"rsbx/internal/rpc"
	"rsbx/internal/workspace"
)

// covAPrepareFixture lays out the helper binaries Prepare requires.
func covAPrepareFixture(t *testing.T) (string, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	for _, helper := range []string{"rsbx-tramp", "rsbx-guard"} {
		if err := os.WriteFile(filepath.Join(dir, helper), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := testCfg()
	cfg.Local.Allow = nil
	cfg.Local.Entry = "/bin/sh"
	cfg.Sandbox.Mount = filepath.Join(dir, "mount")
	cfg.Sandbox.Cache = filepath.Join(dir, "cache")
	return dir, cfg
}

func TestPrepareInvalidPlan__IsRejected(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(string, *config.Config)
		want   string
	}{
		{
			name:   "unresolvable_allow_entry",
			mutate: func(dir string, cfg *config.Config) { cfg.Local.Allow = []string{filepath.Join(dir, "missing")} },
			want:   "local allow path",
		},
		{
			name:   "relative_entry",
			mutate: func(_ string, cfg *config.Config) { cfg.Local.Entry = "bin/sh" },
			want:   "must be an absolute path",
		},
		{
			name: "missing_entry",
			mutate: func(dir string, cfg *config.Config) {
				cfg.Local.Entry = filepath.Join(dir, "missing-entry")
			},
			want: "missing-entry",
		},
		{
			name: "no_local_program",
			mutate: func(_ string, cfg *config.Config) {
				cfg.Local.Allow, cfg.Local.Entry = nil, ""
			},
			want: "nothing could run locally",
		},
		{
			name: "helper_is_directory",
			mutate: func(dir string, _ *config.Config) {
				tramp := filepath.Join(dir, "rsbx-tramp")
				if err := os.Remove(tramp); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(tramp, 0o755); err != nil {
					t.Fatal(err)
				}
			},
			want: "not a regular file",
		},
		{
			name:   "relative_local_tree",
			mutate: func(_ string, cfg *config.Config) { cfg.Local.Paths = []string{"relative/tree"} },
			want:   "not absolute",
		},
		{
			name:   "relative_read_only_tree",
			mutate: func(_ string, cfg *config.Config) { cfg.Local.ReadOnlyPaths = []string{"relative/tree"} },
			want:   "not absolute",
		},
		{
			name:   "relative_exclude_path",
			mutate: func(_ string, cfg *config.Config) { cfg.Local.ExcludePaths = []string{"skills"} },
			want:   `local.exclude_paths: path "skills" is not absolute`,
		},
		{
			name:   "malformed_exclude_glob",
			mutate: func(_ string, cfg *config.Config) { cfg.Local.ExcludePaths = []string{"/tasks/[/home"} },
			want:   `local.exclude_paths: bad pattern "/tasks/[/home"`,
		},
		{
			name: "tls_without_trust_anchor",
			mutate: func(_ string, cfg *config.Config) {
				cfg.Daemon.Transport = "tls"
				cfg.Daemon.Address = "127.0.0.1:1"
				cfg.Daemon.TLSCA = ""
				cfg.Daemon.TLSSkipVerify = false
			},
			want: "daemon TLS",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, cfg := covAPrepareFixture(t)
			tc.mutate(dir, cfg)
			plan, err := Prepare(cfg, dir)
			if err == nil {
				plan.Close()
				t.Fatalf("invalid plan accepted: %+v", plan)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("refusal %v does not mention %q", err, tc.want)
			}
		})
	}
}

func TestPrepare__CompilesCompletePlan(t *testing.T) {
	dir, cfg := covAPrepareFixture(t)
	plan, err := Prepare(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	if plan.Mount != cfg.Sandbox.Mount || plan.Cache != cfg.Sandbox.Cache {
		t.Errorf("plan paths = %+v", plan)
	}
	if plan.Trampoline != filepath.Join(dir, "rsbx-tramp") || plan.Guard != filepath.Join(dir, "rsbx-guard") {
		t.Errorf("helpers = %q, %q", plan.Trampoline, plan.Guard)
	}
	if plan.Target.Socket != cfg.Daemon.Socket {
		t.Errorf("transport socket = %q", plan.Target.Socket)
	}
	if plan.Exec == nil || !slices.Contains(plan.Exec.ExecPaths(), "/bin/sh") {
		t.Errorf("entry not compiled into the policy: %v", plan.Exec)
	}
	if len(plan.sessionToken) != 32 {
		t.Errorf("session token %q is not a 128-bit hex key", plan.sessionToken)
	}
	if plan.Remote == nil {
		t.Error("controller has no preflight connection")
	}
}

func TestPrepareDebugLog__CreatesRequestedFile(t *testing.T) {
	dir, cfg := covAPrepareFixture(t)
	logPath := filepath.Join(dir, "requests.log")
	t.Setenv("ACC_FS_DBG", logPath)
	plan, err := Prepare(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("debug log not created at Prepare time: %v", err)
	}
}

func TestTargetOf__BuildsTransport(t *testing.T) {
	cfg := testCfg()
	cfg.Daemon.Transport = "unix"
	cfg.Daemon.Socket = "/run/rsbx/test.sock"
	target, err := targetOf(cfg)
	if err != nil || target.Socket != cfg.Daemon.Socket {
		t.Fatalf("unix target = %+v, %v", target, err)
	}

	cfg.Daemon.Transport = "ssh"
	cfg.Daemon.Command = `ssh host rsbxd --socket "/tmp/with space"`
	target, err = targetOf(cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ssh", "host", "rsbxd", "--socket", "/tmp/with space"}
	if !slices.Equal(target.Command, want) {
		t.Fatalf("ssh command = %q, want %q", target.Command, want)
	}
	if target.Address != "" || target.TLSConfig != nil {
		t.Errorf("ssh target carries a network transport: %+v", target)
	}

	cfg.Daemon.Transport = "tls"
	cfg.Daemon.TLSCA = ""
	cfg.Daemon.TLSCert = ""
	cfg.Daemon.TLSKey = ""
	cfg.Daemon.TLSSkipVerify = false
	if _, err := targetOf(cfg); err == nil || !strings.Contains(err.Error(), "daemon TLS") {
		t.Fatalf("unusable TLS configuration accepted: %v", err)
	}
}

// covATrustAnchor writes a self-signed CA certificate the client transport
// can verify its daemon against.
func covATrustAnchor(t *testing.T, dir string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "rsbx-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ca.pem")
	body := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTargetOfWithTLS__UsesValidatedTrustAnchor(t *testing.T) {
	dir := t.TempDir()
	cfg := testCfg()
	cfg.Daemon.Transport = "tls"
	cfg.Daemon.Address = "daemon.example:443"
	cfg.Daemon.ServerName = "daemon.example"
	cfg.Daemon.TLSCA = covATrustAnchor(t, dir)
	target, err := targetOf(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if target.Address != cfg.Daemon.Address || target.TLSConfig == nil {
		t.Fatalf("TLS target = %+v", target)
	}
	if target.TLSConfig.RootCAs == nil || target.TLSConfig.ServerName != cfg.Daemon.ServerName {
		t.Errorf("TLS config = %+v", target.TLSConfig)
	}
	if target.Socket != "" || target.Command != nil {
		t.Errorf("TLS target carries a second transport: %+v", target)
	}
	if _, err := targetOf(&config.Config{Daemon: config.Daemon{
		Transport: "tls", TLSCA: filepath.Join(dir, "missing.pem"),
	}}); err == nil {
		t.Fatal("missing trust anchor accepted")
	}
}

func TestSplitCommand__HonoursTransportQuoting(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want []string
	}{
		{"empty", "", nil},
		{"plain", "ssh host rsbxd", []string{"ssh", "host", "rsbxd"}},
		{"tabs", "a\tb\t c", []string{"a", "b", "c"}},
		{"quoted_spaces", `ssh host --socket "/tmp/with space"`, []string{"ssh", "host", "--socket", "/tmp/with space"}},
		{"adjoining_quotes", `a"b c"d`, []string{"ab cd"}},
		{"escaped_quote", `"a\"b"`, []string{`a"b`}},
		{"unterminated_quote", `"unterminated`, []string{"unterminated"}},
		{"backslash_outside_quotes", `a\ b`, []string{`a\`, "b"}},
		{"empty_argument", `""`, []string{""}},
		{"surrounding_spaces", "  a  ", []string{"a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := splitCommand(tc.in)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("splitCommand(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestHasPath__KeepsOnlyVisibleNames(t *testing.T) {
	dir := tempDirOutsideTmp(t)
	tree := filepath.Join(dir, "agent-home")
	plan := planFor(t, dir, []string{"/bin/sh"}, []string{tree})
	for _, tc := range []struct {
		path string
		want bool
	}{
		{tree, true},
		{filepath.Join(tree, "state.json"), true},
		{dir, true},
		{"/tmp", true},
		{"/tmp/scratch", true},
		{filepath.Join(dir, "agent-home-other"), true},
		{BrokerDir, false},
		{BrokerDir + "/session", false},
		{HelperDir, false},
		{OldRootPath, false},
		{"/proc", false},
		{"/proc/self", false},
		{"/dev", false},
		{"/dev/null", false},
	} {
		if got := plan.hasPath(tc.path); got != tc.want {
			t.Errorf("hasPath(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestDedupePaths__DropsBlanksAndRepeats(t *testing.T) {
	got := dedupePaths([]string{"", "a", "b", "a", "", "b", "c"})
	if !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Fatalf("dedupePaths = %q", got)
	}
	if empty := dedupePaths(nil); len(empty) != 0 {
		t.Fatalf("dedupePaths(nil) = %q", empty)
	}
}

func TestShellAllowlisted__MatchesShellBasenames(t *testing.T) {
	dir := t.TempDir()
	program := func(name string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, name := range []string{"sh", "bash", "dash", "ash", "zsh", "ksh"} {
		pol, err := policy.New([]string{program(name)})
		if err != nil {
			t.Fatal(err)
		}
		if !shellAllowlisted(pol) {
			t.Errorf("%s not recognized as a command shell", name)
		}
	}
	pol, err := policy.New([]string{program("cattool")})
	if err != nil {
		t.Fatal(err)
	}
	if shellAllowlisted(pol) {
		t.Error("non-shell program recognized as a command shell")
	}
}

func TestStartupDiagnostics__ReportsLocalOnlyPrograms(t *testing.T) {
	dir := t.TempDir()
	shellPath := filepath.Join(dir, "sh")
	if err := os.WriteFile(shellPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	catPath := filepath.Join(dir, "cattool")
	if err := os.WriteFile(catPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	shellPolicy, err := policy.New([]string{shellPath})
	if err != nil {
		t.Fatal(err)
	}
	catPolicy, err := policy.New([]string{catPath})
	if err != nil {
		t.Fatal(err)
	}
	if warnings := (&Plan{}).StartupDiagnostics(context.Background()); len(warnings) != 0 {
		t.Fatalf("plan without policy produced warnings: %q", warnings)
	}
	warnings := (&Plan{Exec: catPolicy}).StartupDiagnostics(context.Background())
	if len(warnings) != 1 || !strings.Contains(warnings[0], "no command shell") {
		t.Fatalf("shell warning = %q", warnings)
	}
	if warnings := (&Plan{Exec: shellPolicy}).StartupDiagnostics(context.Background()); len(warnings) != 0 {
		t.Fatalf("shell-only plan produced warnings: %q", warnings)
	}

	// A daemon that cannot be reached is reported per local program: this is
	// the hint that the same path is absent from the daemon's tree.
	plan := &Plan{
		Exec:   shellPolicy,
		Remote: rpc.NewFS(rpc.Target{Socket: filepath.Join(dir, "absent.sock")}),
	}
	t.Cleanup(func() { plan.Remote.Close() })
	warnings = plan.StartupDiagnostics(context.Background())
	if len(warnings) != 1 || !strings.Contains(warnings[0], shellPath) ||
		!strings.Contains(warnings[0], "not present on the daemon") {
		t.Fatalf("missing remote program warning = %q", warnings)
	}
}

// Glob matches that are not directories are reported as startup diagnostics,
// even when there is no policy to probe the daemon with.
func TestStartupDiagnostics__ReportsIgnoredGlobMatches(t *testing.T) {
	base := t.TempDir()
	file := filepath.Join(base, "plain")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	glob := filepath.Join(base, "*")
	set, err := paths.New([]string{glob}, false)
	if err != nil {
		t.Fatal(err)
	}
	warnings := (&Plan{Local: set}).StartupDiagnostics(context.Background())
	if len(warnings) != 1 || !strings.Contains(warnings[0], glob) || !strings.Contains(warnings[0], file) {
		t.Fatalf("startup diagnostics = %q, want rule and ignored path", warnings)
	}
}

func TestStartupDiagnosticsCanceled__StopsWaitingForDaemon(t *testing.T) {
	dir := t.TempDir()
	shellPath := filepath.Join(dir, "sh")
	if err := os.WriteFile(shellPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	shellPolicy, err := policy.New([]string{shellPath})
	if err != nil {
		t.Fatal(err)
	}
	// The socket lives in a short directory: a unix socket path is capped at
	// just over a hundred bytes, and t.TempDir embeds the whole test name.
	sockDir, err := os.MkdirTemp("", "rsbx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "d.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan struct{})
	closed := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		close(accepted)
		defer conn.Close()
		defer close(closed)
		// The daemon accepts and never answers; only closing the transport
		// releases the pending stat.
		_, _ = io.Copy(io.Discard, conn)
	}()
	plan := &Plan{
		Exec:   shellPolicy,
		Remote: rpc.NewFS(rpc.Target{Socket: sock}),
	}
	t.Cleanup(func() { plan.Remote.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan []string, 1)
	go func() { result <- plan.StartupDiagnostics(ctx) }()
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("diagnostics never dialled the daemon")
	}
	cancel()
	select {
	case warnings := <-result:
		if len(warnings) != 0 {
			t.Fatalf("canceled diagnostics reported hazards: %q", warnings)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled diagnostics kept waiting for the daemon")
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("canceled diagnostics left the transport open")
	}
}

func TestEnsureWorkspaceMissingState__IsRejected(t *testing.T) {
	plan := &Plan{}
	if err := plan.EnsureWorkspace(context.Background()); err != nil {
		t.Fatalf("workspace-less plan refused: %v", err)
	}
	plan.Workspace = &workspace.Spec{Path: ""}
	if err := plan.EnsureWorkspace(context.Background()); err != nil {
		t.Fatalf("empty workspace path refused: %v", err)
	}
	plan.Workspace = &workspace.Spec{Path: "/daemon/tree/task"}
	if err := plan.EnsureWorkspace(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "closed") {
		t.Fatalf("closed session connection accepted: %v", err)
	}
	other := &Plan{
		Workspace: &workspace.Spec{Path: "relative/task"},
		Remote:    rpc.NewFS(rpc.Target{Socket: filepath.Join(t.TempDir(), "absent.sock")}),
	}
	t.Cleanup(func() { other.Remote.Close() })
	if err := other.EnsureWorkspace(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "not absolute") {
		t.Fatalf("relative workspace accepted: %v", err)
	}
}

func TestSetWorkspaceInvalidPath__IsRejected(t *testing.T) {
	plan, _ := testPlan(t, []string{"/bin/sh"}, nil)
	if err := plan.SetWorkspace("relative/task", ""); err == nil ||
		!strings.Contains(err.Error(), "not absolute") {
		t.Fatalf("relative workspace accepted: %v", err)
	}
	if err := plan.SetWorkspace("", ""); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty workspace accepted: %v", err)
	}
	// The session's final path rules are re-read here; a configuration that
	// cannot be expanded must refuse the workspace, not start somewhere else.
	broken, _ := testPlan(t, []string{"/bin/sh"}, nil)
	broken.Cfg.Local.Paths = []string{"relative/tree"}
	if err := broken.SetWorkspace("/daemon/tree/task", ""); err == nil ||
		!strings.Contains(err.Error(), "not absolute") {
		t.Fatalf("unexpandable session paths accepted: %v", err)
	}
}

func TestMountRootWithoutMountPoint__ReportsFailure(t *testing.T) {
	dir := tempDirOutsideTmp(t)
	plan := planFor(t, dir, []string{"/bin/sh"}, nil)
	plan.Remote = rpc.NewFS(rpc.Target{Socket: filepath.Join(dir, "absent.sock")})
	t.Cleanup(func() { plan.Remote.Close() })
	plan.Mount = filepath.Join(dir, "missing-mount")
	layout := plan.Layout()
	server, err := plan.mountRoot(layout)
	if err == nil {
		server.Unmount()
		t.Fatal("mount on a missing directory succeeded")
	}
	if server != nil || plan.root != nil {
		t.Fatalf("failed mount kept state: server=%v root=%v", server, plan.root)
	}
}

func TestUseSession__AdoptsControllerToken(t *testing.T) {
	plan := &Plan{}
	plan.UseSession("controller-token")
	if plan.sessionToken != "controller-token" {
		t.Fatalf("adopted token = %q", plan.sessionToken)
	}
}

// Guard specs are bounded both ways: encoding and decoding a record larger
// than the wire limit must fail rather than allocate an unbounded buffer.
func TestGuardSpecSizeLimits__AreEnforced(t *testing.T) {
	spec := guardTestSpec()
	spec.Argv = []string{strings.Repeat("x", maxGuardSpecSize)}
	if _, err := json.Marshal(spec); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized guard spec encoded: %v", err)
	}
	var nilSpec *GuardSpec
	if err := nilSpec.UnmarshalJSON([]byte(`{}`)); err == nil || !strings.Contains(err.Error(), "nil") {
		t.Fatalf("nil receiver accepted: %v", err)
	}
	oversized := make([]byte, maxGuardSpecSize+1)
	if err := spec.UnmarshalJSON(oversized); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized guard document decoded: %v", err)
	}
}

func TestReadGuardSpecEmptyOrUnsealed__IsRejected(t *testing.T) {
	empty := guardTestFD(t, nil, guardTestSeals)
	if _, err := ReadGuardSpec(empty); err == nil || !strings.Contains(err.Error(), "size 0") {
		t.Fatalf("empty sealed record accepted: %v", err)
	}
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pipe[1])
	if _, err := ReadGuardSpec(pipe[0]); err == nil || !strings.Contains(err.Error(), "seals") {
		t.Fatalf("non-memfd descriptor accepted: %v", err)
	}
}

// Without CAP_SETPCAP the privilege drop cannot start; it must report the
// refusal instead of continuing with a partly restricted thread. The test is
// skipped where the process could actually change its own credentials.
func TestDropExecutionPrivileges__FailsClosedWithoutCapSetpcap(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: the drop would take effect")
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(status), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != "CapEff:" {
			continue
		}
		var effective uint64
		for _, digit := range fields[1] {
			var value uint64
			switch {
			case digit >= '0' && digit <= '9':
				value = uint64(digit - '0')
			case digit >= 'a' && digit <= 'f':
				value = uint64(digit-'a') + 10
			default:
				t.Fatalf("unexpected capability mask %q", fields[1])
			}
			effective = effective<<4 | value
		}
		if effective&(1<<8) != 0 { // CAP_SETPCAP
			t.Skip("process holds CAP_SETPCAP: the drop would take effect")
		}
	}
	securebits, _, errno := unix.RawSyscall6(unix.SYS_PRCTL, unix.PR_GET_SECUREBITS, 0, 0, 0, 0, 0)
	if errno != 0 {
		t.Skipf("cannot read securebits: %v", errno)
	}
	const secureNoRootLocked = 1<<0 | 1<<1
	if securebits&secureNoRootLocked == secureNoRootLocked {
		t.Skip("SECURE_NOROOT is already locked")
	}
	if err := DropExecutionPrivileges(); err == nil {
		t.Fatal("privilege drop without CAP_SETPCAP reported success")
	}
}
