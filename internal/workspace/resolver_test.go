package workspace_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rsbx/internal/paths"
	"rsbx/internal/workspace"
)

func TestValidateLocalResolver__RejectsWorkspaceAndSeedOverlap(t *testing.T) {
	local := (&paths.Set{}).WithResolvers([]string{"/etc/hosts", "/etc/resolv.conf"})
	if err := workspace.Validate(workspace.Spec{Path: "/etc/hosts", Local: local}); err == nil || !strings.Contains(err.Error(), "workspace /etc/hosts overlaps local resolver /etc/hosts") {
		t.Fatalf("workspace at resolver path accepted: %v", err)
	}
	if err := workspace.Validate(workspace.Spec{Path: "/etc/hosts/task", Local: local}); err == nil || !strings.Contains(err.Error(), "overlaps local resolver") {
		t.Fatalf("workspace under resolver path accepted: %v", err)
	}
	if err := workspace.Validate(workspace.Spec{Path: "/etc", Local: local}); err == nil || !strings.Contains(err.Error(), "overlaps local resolver") {
		t.Fatalf("workspace containing resolver path accepted: %v", err)
	}
	if err := workspace.Validate(workspace.Spec{Path: "/etc/passwd", Local: local}); err != nil {
		t.Fatalf("unrelated workspace rejected: %v", err)
	}

	seed := t.TempDir()
	resolver := filepath.Join(seed, "resolv.conf")
	if err := os.WriteFile(resolver, []byte("nameserver 127.0.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	seedLocal := (&paths.Set{}).WithResolvers([]string{resolver})
	err := workspace.Validate(workspace.Spec{Path: "/remote/ws", Seed: seed, Local: seedLocal})
	if err == nil || !strings.Contains(err.Error(), "workspace seed") || !strings.Contains(err.Error(), "overlaps local resolver") {
		t.Fatalf("seed overlapping resolver accepted: %v", err)
	}
}
