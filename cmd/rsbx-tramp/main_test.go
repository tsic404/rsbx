//go:build linux && (amd64 || arm64)

package main

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"rsbx/internal/proto"
	"rsbx/internal/pty"
)

// This is a test-binary subprocess entrypoint, not a production self-test or
// environment-controlled bypass in rsbx-tramp.
func TestGatewayExitStatusHelper(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "--rsbx-test-exit-code" {
		return
	}
	code, err := strconv.Atoi(os.Args[len(os.Args)-1])
	if err != nil {
		t.Fatal(err)
	}
	if err := exitGatewayStatus(code); err != nil {
		fmt.Fprintln(os.Stderr, "rsbx-tramp:", err)
		os.Exit(127)
	}
	t.Fatal("exitGatewayStatus returned without exiting")
}

// TestExitGatewayStatus__ExitsNormallyWithTheEntryStatus pins the interactive
// session's exit convention (C-15:205, M-3:32): the proxy ends normally with
// the entry's numeric state. A negative protocol status is the pipe-session
// signal encoding and out of contract here; it is rejected explicitly and the
// proxy still ends normally, never signaled.
func TestExitGatewayStatus__ExitsNormallyWithTheEntryStatus(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []int{0, 1, 23, 37, 42, 125, 255, -int(syscall.SIGTERM), -int(syscall.SIGINT),
		-int(syscall.SIGKILL), -int(syscall.SIGQUIT), -64} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, executable, "-test.run=^TestGatewayExitStatusHelper$",
				"--", "--rsbx-test-exit-code", strconv.Itoa(code))
			command.Dir = t.TempDir()
			output, err := command.CombinedOutput()
			if ctx.Err() != nil {
				t.Fatalf("status propagation timed out: %s", output)
			}
			if command.ProcessState == nil {
				t.Fatalf("helper did not start: %v: %s", err, output)
			}
			status, ok := command.ProcessState.Sys().(syscall.WaitStatus)
			if !ok {
				t.Fatal("helper returned no Linux wait status")
			}
			if status.Signaled() {
				t.Fatalf("status %d made the proxy die by signal %v: %s", code, status.Signal(), output)
			}
			if !status.Exited() {
				t.Fatalf("status %d ended %v, want a normal exit", code, status)
			}
			if code >= 0 {
				if status.ExitStatus() != code {
					t.Fatalf("normal status %d became %d: %s", code, status.ExitStatus(), output)
				}
				return
			}
			if status.ExitStatus() != 127 {
				t.Fatalf("negative status %d became exit %d, want the explicit failure 127", code, status.ExitStatus())
			}
			if !strings.Contains(string(output), "not a numeric exit state") {
				t.Fatalf("negative status %d was not named as out of contract: %s", code, output)
			}
		})
	}
}

func TestExitGatewayNegativeStatus__ReturnsError(t *testing.T) {
	for _, code := range []int{-1, -64, -65, -2147483648, -int(syscall.SIGTERM), -int(syscall.SIGINT),
		-int(syscall.SIGSTOP), -int(syscall.SIGCONT), -int(syscall.SIGCHLD), -int(syscall.SIGWINCH)} {
		if err := exitGatewayStatus(code); err == nil {
			t.Fatalf("negative status %d accepted as an interactive session status", code)
		}
	}
}

func ttyTestRequest() *proto.ExecReq {
	return &proto.ExecReq{
		Target: "/captured/target",
		Argv:   []string{"not-the-target", "arg"},
		Env:    []string{"A=captured", "RSBX_TRAMP_TARGET=/evil", "RSBX_TRAMP_CMD=evil"},
		Dir:    "/captured/cwd",
		TTY:    true,
		Rows:   12,
		Cols:   13,
	}
}

func TestGatewayDevNullStdio__ClearsTerminalGeometryKeepsCapture(t *testing.T) {
	device, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	req := ttyTestRequest()
	if _, err := configureGatewayTTY(req, device, device); err != nil {
		t.Fatal(err)
	}
	want := ttyTestRequest()
	want.TTY, want.Rows, want.Cols = false, 0, 0
	if !reflect.DeepEqual(req, want) {
		t.Fatalf("nonterminal detection changed captured fields or retained TTY: %#v", req)
	}
}

func TestGatewayPTYStdio__AppliesRealSizeAndRejectsRedirectedStdout(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: a real pseudo-terminal is not a unit test")
	}
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	if err := pty.SetWinsize(slave, 41, 113); err != nil {
		t.Fatal(err)
	}
	captured, err := pty.Capture(slave)
	if err != nil {
		t.Fatal(err)
	}
	req := ttyTestRequest()
	if _, err := configureGatewayTTY(req, slave, slave); err != nil {
		t.Fatal(err)
	}
	want := ttyTestRequest()
	want.TTY, want.Rows, want.Cols = true, 41, 113
	want.Termios = pty.Encode(captured)
	if !reflect.DeepEqual(req, want) {
		t.Fatalf("TTY detection did not preserve capture, mode and real size: %#v", req)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	if _, err := configureGatewayTTY(req, slave, writer); err != nil {
		t.Fatal(err)
	}
	if req.TTY || req.Rows != 0 || req.Cols != 0 || req.Termios != nil {
		t.Fatal("redirected stdout was treated as a terminal")
	}
}

func TestGatewayMainSource__UsesCapturedRequestFixedBrokerAndInheritedStdio(t *testing.T) {
	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate gateway command source")
	}
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(filepath.Dir(testFile), "main.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var capturedRequest, fixedSession, rechecksOwnership, replaysInterrupt bool
	ast.Inspect(file, func(node ast.Node) bool {
		switch shape := node.(type) {
		case *ast.AssignStmt:
			for _, lhs := range shape.Lhs {
				setHookFlag(lhs, &rechecksOwnership, &replaysInterrupt)
			}
			return true
		case *ast.KeyValueExpr:
			setHookFlag(shape, &rechecksOwnership, &replaysInterrupt)
			return true
		}
		selector, ok := node.(*ast.SelectorExpr)
		if ok {
			if pkg, ok := selector.X.(*ast.Ident); ok && pkg.Name == "os" {
				switch selector.Sel.Name {
				case "Getenv", "LookupEnv", "Environ", "ExpandEnv", "Getwd", "Readlink", "Executable":
					t.Errorf("gateway command derives launch state through os.%s", selector.Sel.Name)
				}
			}
		}
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok = call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := selector.X.(*ast.Ident)
		if !ok {
			return true
		}
		if pkg.Name == "sandbox" && selector.Sel.Name == "ReadGatewayRequest" {
			capturedRequest = len(call.Args) == 0
		}
		if pkg.Name != "rpc" || selector.Sel.Name != "RunSessionContextBeforeRead" {
			return true
		}
		if len(call.Args) != 7 {
			t.Fatal("gateway session no longer has context, target, request, inherited stdio and the terminal hooks")
		}
		hook, ok := call.Args[6].(*ast.Ident)
		if !ok || hook.Name != "hooks" {
			t.Fatal("gateway session does not pass the terminal hooks")
		}
		target, ok := call.Args[1].(*ast.CompositeLit)
		if !ok || len(target.Elts) != 1 {
			t.Fatal("gateway session transport is not a fixed socket target")
		}
		entry, ok := target.Elts[0].(*ast.KeyValueExpr)
		if !ok {
			t.Fatal("gateway target is not keyed by Socket")
		}
		key, ok := entry.Key.(*ast.Ident)
		if !ok || key.Name != "Socket" {
			t.Fatal("gateway transport can select a command")
		}
		value, ok := entry.Value.(*ast.SelectorExpr)
		if !ok {
			t.Fatal("gateway socket does not use sandbox.BrokerSock")
		}
		owner, ok := value.X.(*ast.Ident)
		if !ok || owner.Name != "sandbox" || value.Sel.Name != "BrokerSock" {
			t.Fatal("gateway socket does not use sandbox.BrokerSock")
		}
		request, ok := call.Args[2].(*ast.Ident)
		if !ok || request.Name != "req" {
			t.Fatal("gateway session does not pass the captured request")
		}
		for i, name := range []string{"Stdin", "Stdout", "Stderr"} {
			stream, ok := call.Args[i+3].(*ast.SelectorExpr)
			if !ok {
				t.Fatalf("gateway does not inherit %s", name)
			}
			owner, ok := stream.X.(*ast.Ident)
			if !ok || owner.Name != "os" || stream.Sel.Name != name {
				t.Fatalf("gateway does not inherit %s", name)
			}
		}
		fixedSession = true
		return true
	})
	if !capturedRequest || !fixedSession {
		t.Fatal("gateway command lost its captured request or fixed broker session")
	}
	if !rechecksOwnership || !replaysInterrupt {
		t.Fatal("gateway session does not re-check terminal ownership and replay the interrupt byte")
	}
}

// setHookFlag records a terminal hook installed as either a field assignment
// or a key in the hooks literal, so the source check does not depend on which
// form the gateway uses.
func setHookFlag(expr ast.Expr, rechecksOwnership, replaysInterrupt *bool) {
	switch node := expr.(type) {
	case *ast.SelectorExpr:
		if name, ok := node.X.(*ast.Ident); !ok || name.Name != "hooks" {
			return
		}
		switch node.Sel.Name {
		case "BeforeWait":
			*rechecksOwnership = true
		case "Interrupt":
			*replaysInterrupt = true
		}
	case *ast.KeyValueExpr:
		if key, ok := node.Key.(*ast.Ident); ok {
			switch key.Name {
			case "BeforeWait":
				*rechecksOwnership = true
			case "Interrupt":
				*replaysInterrupt = true
			}
		}
	}
}
