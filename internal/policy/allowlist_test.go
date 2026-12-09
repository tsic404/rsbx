package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// covPolicyBinary writes a regular executable file with arbitrary content.
func covPolicyBinary(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// A nil policy is the "no policy compiled" case; every query has to answer
// negatively rather than panic, because callers build it only after config.
func TestNilPolicyAccessors__AnswerNothing(t *testing.T) {
	var p *Policy
	if p.ExecPaths() != nil || p.RuntimePaths() != nil {
		t.Error("nil policy reported paths")
	}
	if p.IsLocal("/bin/sh") || p.IsAliasTarget("/bin/sh") {
		t.Error("nil policy allowed execution")
	}
	if _, _, ok := p.InterpreterFor("/bin/sh"); ok {
		t.Error("nil policy reported an interpreter")
	}
	if _, _, ok := p.EnvInterpreterFor("/bin/sh"); ok {
		t.Error("nil policy reported an env interpreter")
	}
	if _, ok := p.InterpreterSpellingFor("/bin/sh"); ok {
		t.Error("nil policy reported a spelling")
	}
}

// A getter answers only for the absolute spelling it compiled; a relative name
// never names a host file.
func TestPolicyQueriesForRelativeName__Decline(t *testing.T) {
	dir := t.TempDir()
	binary := covPolicyBinary(t, dir, "tool", "program")
	p, err := New([]string{binary})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := p.InterpreterFor("tool"); ok {
		t.Error("relative interpreter query answered")
	}
	if _, _, ok := p.EnvInterpreterFor("tool"); ok {
		t.Error("relative env interpreter query answered")
	}
	if _, ok := p.InterpreterSpellingFor("tool"); ok {
		t.Error("relative spelling query answered")
	}
}

// Resolve answers what PATH would execute: a name containing a slash is a
// literal path, and the search skips empty entries and non-executable files.
func TestResolve__FollowsPATHExecutableRules(t *testing.T) {
	if got := Resolve("./tool", ""); got != "tool" {
		t.Errorf("slash name = %q, want it cleaned literally", got)
	}
	first, second := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(first, "tool"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	want := covPolicyBinary(t, second, "tool", "x")
	pathVar := first + string(os.PathListSeparator) + "" + string(os.PathListSeparator) + second
	if got := Resolve("tool", pathVar); got != want {
		t.Errorf("Resolve = %q, want %q", got, want)
	}
	if got := Resolve("absent", pathVar); got != "" {
		t.Errorf("absent name = %q, want empty", got)
	}
}

// A directory entry that is not executable is not an execution grant: the
// snapshot names concrete files only.
func TestNewDirectoryRule__IncludesExecutablesAndSkipsTheRest(t *testing.T) {
	dir := t.TempDir()
	exec := covPolicyBinary(t, dir, "run", "program")
	sub := filepath.Join(dir, "nested")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	nestedExec := covPolicyBinary(t, sub, "deep", "program")
	if err := os.WriteFile(filepath.Join(dir, "data.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := New([]string{"", "  ", dir})
	if err != nil {
		t.Fatal(err)
	}
	if !p.IsLocal(exec) || !p.IsLocal(nestedExec) {
		t.Fatalf("executables missing from snapshot: %v", p.ExecPaths())
	}
	if p.IsLocal(filepath.Join(dir, "data.txt")) {
		t.Fatal("non-executable file became a grant")
	}
}

// A dangling link inside a walked directory cannot be named as a concrete
// executable, so the snapshot is refused instead of skipping it silently.
func TestNewDirectoryWithDanglingLink__RefusesSnapshot(t *testing.T) {
	dir := t.TempDir()
	covPolicyBinary(t, dir, "run", "program")
	if err := os.Symlink(filepath.Join(dir, "gone"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := New([]string{dir}); err == nil || !strings.Contains(err.Error(), "local allow path") {
		t.Fatalf("dangling link error = %v", err)
	}
}

// Each expansion failure names the configured input so a typo is actionable.
func TestNewBadInputs__NameTheOffendingPath(t *testing.T) {
	dir := t.TempDir()
	nonExec := filepath.Join(dir, "plain")
	if err := os.WriteFile(nonExec, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"non-executable", nonExec, "not an executable regular file"},
		{"missing", filepath.Join(dir, "absent"), "local allow path"},
		{"bad glob", filepath.Join(dir, "bad["), "bad pattern"},
		{"bare name", "rsbx-cov-absent-tool", "not found in PATH"},
	}
	t.Setenv("PATH", t.TempDir())
	for _, c := range cases {
		_, err := New([]string{c.input})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error = %v, want it to mention %q", c.name, err, c.want)
		}
	}
}

// WithExtra compiles a new snapshot that includes the entry program while
// keeping every configured executable; it never mutates the original.
func TestWithExtra__AddsExplicitExecutableToNewSnapshot(t *testing.T) {
	dir := t.TempDir()
	first := covPolicyBinary(t, dir, "first", "program")
	second := covPolicyBinary(t, dir, "second", "program")
	p, err := New([]string{first})
	if err != nil {
		t.Fatal(err)
	}
	wider, err := p.WithExtra(second)
	if err != nil {
		t.Fatal(err)
	}
	if !wider.IsLocal(first) || !wider.IsLocal(second) {
		t.Fatalf("extra snapshot = %v", wider.ExecPaths())
	}
	if p.IsLocal(second) {
		t.Fatal("WithExtra mutated the original policy")
	}
	if _, err := p.WithExtra(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("unresolvable extra executable accepted")
	}
}

// A runtime asset has to be an absolute name; a relative one would resolve
// against whatever working directory the daemon happens to have.
func TestAddRuntimeRelativePath__Rejected(t *testing.T) {
	p := &Policy{aliases: map[string]string{}}
	c := &dependencyCompiler{policy: p, runtime: map[string]bool{}}
	if _, err := c.addRuntime("lib/libc.so"); err == nil || !strings.Contains(err.Error(), "not absolute") {
		t.Fatalf("error = %v", err)
	}
}

// executableAliases follows parent-directory links and each link in turn; a
// relative link text is joined to the directory it lives in.
func TestExecutableAliases__ResolvesRelativeLinkAndRealTarget(t *testing.T) {
	dir := t.TempDir()
	real := covPolicyBinary(t, dir, "real", "program")
	link := filepath.Join(dir, "link")
	if err := os.Symlink("real", link); err != nil {
		t.Fatal(err)
	}
	aliases, resolved, err := executableAliases(link)
	if err != nil {
		t.Fatal(err)
	}
	foundLink, foundReal := false, false
	for _, alias := range aliases {
		switch alias {
		case link:
			foundLink = true
		case real:
			foundReal = true
		}
	}
	if !foundLink || !foundReal || resolved != real {
		t.Fatalf("aliases = %v, real = %q", aliases, resolved)
	}
}

func TestExecutableAliasesCycle__Rejected(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	if err := os.Symlink("b", a); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a", b); err != nil {
		t.Fatal(err)
	}
	if _, _, err := executableAliases(a); err == nil || !strings.Contains(err.Error(), "symlink cycle") {
		t.Fatalf("cycle error = %v", err)
	}
}

func TestExecutableAliasesTooManyLinks__Rejected(t *testing.T) {
	dir := t.TempDir()
	const depth = 41
	for i := range depth {
		next := fmt.Sprintf("link%d", i+1)
		if i == depth-1 {
			next = "real"
		}
		if err := os.Symlink(next, filepath.Join(dir, fmt.Sprintf("link%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "real"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := executableAliases(filepath.Join(dir, "link0")); err == nil || !strings.Contains(err.Error(), "too many symlinks") {
		t.Fatalf("link chain error = %v", err)
	}
}

// A non-regular file is not an executable asset even when it has the execute
// bit; a FIFO would otherwise look like a program until exec time.
func TestExecutableAliasesNonRegular__Rejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(path, 0o755); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	if _, _, err := executableAliases(path); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("fifo error = %v", err)
	}
}

func TestExecutableAliasesMissingPaths__ReturnErrors(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := executableAliases(filepath.Join(dir, "absent")); err == nil {
		t.Fatal("missing file was accepted")
	}
	if _, _, err := executableAliases(filepath.Join(dir, "missing-parent", "file")); err == nil {
		t.Fatal("missing parent was accepted")
	}
}
