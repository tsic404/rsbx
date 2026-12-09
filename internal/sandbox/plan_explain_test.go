package sandbox

import (
	"fmt"
	"strings"
	"testing"

	"rsbx/internal/workspace"
)

// Explain is what a user reads before mounting anything; every section it
// promises has to be present, and an unset workspace must say so instead of
// printing a path nobody asked for.
func TestExplainWithoutWorkspace__NamesSectionsAndNoWorkspace(t *testing.T) {
	plan, _ := testPlan(t, []string{"/bin/sh"}, []string{"/local/tree"})
	plan.Trampoline = "/helpers/rsbx-tramp"
	got := plan.Explain()
	for _, want := range []string{
		"mount:       /mnt/x",
		"trampoline:  /helpers/rsbx-tramp",
		"user ns:     " + fmt.Sprint(plan.Cfg.Sandbox.UnshareUser),
		"workspace:   none",
		"local (1):",
		"  /bin/sh",
		"local trees (1):",
		"rw    /local/tree",
		"landlock (",
		"launcher:    reexec",
		"-rsbx-launch-fd 3",
		"namespaces mount,pid,ipc,uts" + namespaces(plan) + ")",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("plan explanation misses %q:\n%s", want, got)
		}
	}
	if !strings.HasSuffix(got, "\n") {
		t.Fatalf("plan explanation is not newline-terminated: %q", got)
	}
}

// A declared workspace is part of the plan: its native path and the local seed
// must be visible.
func TestExplainWithWorkspace__NamesPathAndSeed(t *testing.T) {
	plan, _ := testPlan(t, nil, nil)
	plan.Workspace = &workspace.Spec{Path: "/proj/tasks/t1", Seed: "/home/u/seed"}
	got := plan.Explain()
	if !strings.Contains(got, "workspace:   /proj/tasks/t1 (seed /home/u/seed)") {
		t.Fatalf("workspace line missing path or seed:\n%s", got)
	}
}

func TestNamespacesWithUserNamespace__AddsUserNamespace(t *testing.T) {
	plan, _ := testPlan(t, nil, nil)
	plan.Cfg.Sandbox.UnshareUser = true
	if got := namespaces(plan); got != ",user" {
		t.Fatalf("namespaces = %q, want user namespace listed", got)
	}
	plan.Cfg.Sandbox.UnshareUser = false
	if got := namespaces(plan); got != "" {
		t.Fatalf("namespaces = %q, want no user namespace", got)
	}
}
