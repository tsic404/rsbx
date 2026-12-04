package paths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetOverlappingRoots__LongestPrefixDecidesLocalityAndWritability(t *testing.T) {
	ro, err := New([]string{"/usr"}, true)
	if err != nil {
		t.Fatal(err)
	}
	rw, err := New([]string{"/work"}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		p        string
		local    bool
		writable bool
	}{
		{"/usr/bin/gcc", true, false},
		{"/usr", true, false},
		{"/work", true, true},
		{"/work/src/a.c", true, true},
		{"/usalike/x", false, false},  // a prefix must end at a separator
		{"/etc/passwd", false, false}, // unlisted: answered by the daemon
	} {
		got := ro.IsLocal(c.p) || rw.IsLocal(c.p)
		writable := ro.Writable(c.p) || rw.Writable(c.p)
		if got != c.local || writable != c.writable {
			t.Errorf("%s: local=%v writable=%v, want %v/%v", c.p, got, writable, c.local, c.writable)
		}
	}
}

func TestNewRelativePath__ReturnsError(t *testing.T) {
	if _, err := New([]string{"relative/path"}, false); err == nil {
		t.Fatal("relative path accepted")
	}
}

func TestSetRootMissingOnDisk__StillMatchesDescendants(t *testing.T) {
	s, err := New([]string{"/does/not/exist"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !s.IsLocal("/does/not/exist/later") {
		t.Fatal("absent entry stopped matching")
	}
}

// WithReadOnly keeps the longest-prefix order, so a writable subtree inside a
// read-only tree stays writable.
func TestWithReadOnlyOverNestedWritable__KeepsLongestPrefix(t *testing.T) {
	s, err := New([]string{"/usr", "/usr/local/work"}, false)
	if err != nil {
		t.Fatal(err)
	}
	s = s.WithReadOnly(map[string]bool{"/usr": true})
	if !s.Writable("/usr/local/work/x") {
		t.Error("writable subtree became read-only")
	}
	if s.Writable("/usr/bin/gcc") {
		t.Error("read-only tree became writable")
	}
}

func TestWithDuplicateRules__ReadOnlyWinsAndRootsDedupe(t *testing.T) {
	first, err := New([]string{"/usr"}, true)
	if err != nil {
		t.Fatal(err)
	}
	second, err := New([]string{"/work", "/usr"}, false)
	if err != nil {
		t.Fatal(err)
	}
	merged := first.With(second)
	if !merged.IsLocal("/usr/bin") || merged.Writable("/usr/bin") {
		t.Error("a writable duplicate turned a read-only tree writable")
	}
	if !merged.IsLocal("/work/file") || !merged.Writable("/work/file") {
		t.Error("new rule missing after merge")
	}
	if len(merged.Roots()) != 2 {
		t.Errorf("roots = %v, want two distinct prefixes", merged.Roots())
	}

	// The same rule arriving read-only must win even when the existing set
	// already holds it writable: local.paths and read_only_paths may name the
	// same prefix, and the narrower promise is the safe one.
	writable, err := New([]string{"/work"}, false)
	if err != nil {
		t.Fatal(err)
	}
	readOnly, err := New([]string{"/work"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if merged := writable.With(readOnly); merged.Writable("/work/file") {
		t.Error("read-only duplicate did not win over writable")
	}

	snapshot := &Set{rules: []Rule{
		{Prefix: "/state"},
		{Prefix: "/state"},
	}}
	snapshotRO, err := New([]string{"/state"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if merged := snapshot.With(snapshotRO); merged.Writable("/state/file") {
		t.Error("a duplicate writable snapshot entry survived a read-only merge")
	}
}

func TestPatternsGlobNotYetOnDisk__ReturnsWritablePattern(t *testing.T) {
	s, err := New([]string{"/work/*/*/codex-home"}, false)
	if err != nil {
		t.Fatal(err)
	}
	got := s.Patterns()
	if len(got) != 1 || got[0].Glob != "/work/*/*/codex-home" || got[0].ReadOnly {
		t.Fatalf("Patterns = %+v, want the writable codex-home glob", got)
	}
}

func TestWithReadOnlyMatchingGlob__MarksPatternReadOnly(t *testing.T) {
	writable, err := New([]string{"/work/*/*/codex-home"}, false)
	if err != nil {
		t.Fatal(err)
	}
	readOnly, err := New([]string{"/work/*/*/codex-home"}, true)
	if err != nil {
		t.Fatal(err)
	}
	merged := writable.With(readOnly)
	got := merged.Patterns()
	if len(got) != 1 || got[0].Glob != "/work/*/*/codex-home" || !got[0].ReadOnly {
		t.Fatalf("Patterns = %+v, want one read-only codex-home glob", got)
	}
}

func TestWithPatterns__AddsGlobToSet(t *testing.T) {
	base, err := New([]string{"/static"}, false)
	if err != nil {
		t.Fatal(err)
	}
	pats, err := New([]string{"/work/*/*/codex-home"}, false)
	if err != nil {
		t.Fatal(err)
	}
	merged := base.WithPatterns(pats.Patterns())
	got := merged.Patterns()
	if len(got) != 1 || got[0].Glob != "/work/*/*/codex-home" {
		t.Fatalf("Patterns after WithPatterns = %+v", got)
	}
}

func TestPatternIntersectsTree__MatchesByGlobDepthAndAnchor(t *testing.T) {
	pat := Pattern{Glob: "/work/*/*/codex-home", Anchor: "/work"}
	cases := []struct {
		tree string
		want bool
	}{
		{"/work/device/task/codex-home", true},
		{"/work/device/task/codex-home/state", true},
		{"/work/device/task/workdir", false},
		{"/work/device/task", true},
		{"/other/codex-home", false},
	}
	for _, c := range cases {
		if got := pat.Intersects(c.tree); got != c.want {
			t.Errorf("Intersects(%q) = %v, want %v", c.tree, got, c.want)
		}
	}
}

func TestSiblingCodexHomeGlob__DoesNotIntersectWorkspaceWorkdir(t *testing.T) {
	pat := Pattern{Glob: "/work/*/*/codex-home", Anchor: "/work"}
	if !pat.Intersects("/work/device/task/workdir") {
		// The glob is not deeper than this workspace, so it cannot name a child
		// of it; a sibling name is the normal layout.
		return
	}
	t.Fatal("sibling codex-home glob intersected a workdir tree")
}

// The anchor may be a symlink whose tail does not exist yet. Resolving only the
// existing prefix keeps the literal spelling when it is really a different
// place: an alias to a control directory must compare at the resolved
// coordinate, because the session itself creates the missing tail later.
func TestPatternCanonicalMissingTailAlias__MatchesResolvedTreeOnly(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	if err := os.Symlink(real, alias); err != nil {
		t.Fatal(err)
	}
	pat := Pattern{
		Glob:   filepath.Join(alias, "sessions", "*"),
		Anchor: filepath.Join(alias, "sessions"),
	}
	canonical := pat.Canonical()
	if !canonical.Intersects(filepath.Join(real, "sessions", "s1")) {
		t.Fatalf("canonical pattern %+v missed the resolved control path", canonical)
	}
	if pat.Intersects(filepath.Join(real, "sessions", "s1")) {
		t.Fatal("literal pattern unexpectedly matched the resolved path")
	}
}

func TestResolveExistingPathWithMissingTail__ResolvesAliasPrefixAndKeepsTail(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	if err := os.Symlink(real, alias); err != nil {
		t.Fatal(err)
	}
	got, err := ResolveExisting(filepath.Join(alias, "missing", "tail"))
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(real, "missing", "tail")
	if got != want {
		t.Fatalf("ResolveExisting = %q, want %q", got, want)
	}
}

func TestPatternCanonicalRootAlias__YieldsRootAnchorWithoutDoubleSlash(t *testing.T) {
	base := t.TempDir()
	alias := filepath.Join(base, "alias-root")
	if err := os.Symlink("/", alias); err != nil {
		t.Fatal(err)
	}
	pat := Pattern{Glob: filepath.Join(alias, "*", "codex-home"), Anchor: alias}
	canonical := pat.Canonical()
	if canonical.Anchor != "/" {
		t.Fatalf("canonical anchor = %q, want the filesystem root", canonical.Anchor)
	}
	if strings.Contains(canonical.Glob, "//") {
		t.Fatalf("canonical glob has double slash: %q", canonical.Glob)
	}
	if !canonical.Intersects(filepath.Join("/srv", "codex-home")) {
		t.Fatalf("canonical pattern %+v missed a root-level match", canonical)
	}
	if canonical.Intersects(filepath.Join("/srv", "nested", "codex-home")) {
		t.Fatal("root alias pattern matched a deeper tree than its suffix allows")
	}
}

func TestPatternAnchorWithBracketCharacters__TreatedLiterally(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "d[1]")
	if err := os.MkdirAll(filepath.Join(dir, "s1"), 0o755); err != nil {
		t.Fatal(err)
	}
	pat := Pattern{Glob: filepath.Join(dir, "*", "codex-home"), Anchor: dir}
	if !pat.Intersects(filepath.Join(dir, "s1", "codex-home")) {
		t.Fatalf("literal bracket anchor was misinterpreted: %+v", pat)
	}
	if pat.Intersects(filepath.Join(base, "d1", "s1", "codex-home")) {
		t.Fatal("literal bracket anchor matched a glob-expanded name")
	}
	canonical := pat.Canonical()
	if !canonical.Intersects(filepath.Join(dir, "s1", "codex-home")) {
		t.Fatalf("canonical literal bracket anchor missed: %+v", canonical)
	}
	if canonical.Intersects(filepath.Join(base, "d1", "s1", "codex-home")) {
		t.Fatal("canonical literal bracket anchor matched a glob-expanded name")
	}
}

// Canonical is the coordinate both the control-directory check and the seed
// check compare against. It must consume the frozen AnchorResolved, not
// re-resolve the configured alias: a retargeted alias after the session rule
// set was frozen cannot move the boundary either check used.
func TestPatternCanonicalAfterAliasRetarget__KeepsFrozenAnchor(t *testing.T) {
	base := t.TempDir()
	authorized := filepath.Join(base, "authorized")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(filepath.Join(authorized, "sessions"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(outside, "sessions"), 0o755); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	if err := os.Symlink(authorized, alias); err != nil {
		t.Fatal(err)
	}
	raw, err := New([]string{filepath.Join(alias, "sessions", "*")}, false)
	if err != nil {
		t.Fatal(err)
	}
	frozen := raw.WithResolvedAnchors()
	if got := frozen.Patterns()[0].AnchorResolved; got != filepath.Join(authorized, "sessions") {
		t.Fatalf("frozen anchor = %q, want %q", got, filepath.Join(authorized, "sessions"))
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, alias); err != nil {
		t.Fatal(err)
	}
	canonical := frozen.Patterns()[0].Canonical()
	if canonical.Anchor != filepath.Join(authorized, "sessions") {
		t.Fatalf("canonical re-resolved to %q after the alias moved", canonical.Anchor)
	}
	if !canonical.Intersects(filepath.Join(authorized, "sessions", "s1")) {
		t.Fatal("frozen canonical coordinate stopped matching the validated boundary")
	}
	if canonical.Intersects(filepath.Join(outside, "sessions", "s1")) {
		t.Fatal("canonical followed the retargeted alias")
	}
}
