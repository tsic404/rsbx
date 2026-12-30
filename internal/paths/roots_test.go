package paths

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// A glob that filepath.Glob cannot compile must fail the whole set: silently
// skipping it would serve a tree the caller never got a rule for.
func TestNewMalformedGlob__RejectedWithPattern(t *testing.T) {
	_, err := New([]string{"/tmp/rsbx-cov-bad["}, false)
	if err == nil {
		t.Fatal("malformed glob accepted")
	}
	if !strings.Contains(err.Error(), "bad pattern") {
		t.Errorf("error = %v, want it to name the bad pattern", err)
	}
}

// A glob that matches existing directories contributes dynamic roots: the
// session may recreate those names, so GlobRoots reports them and a read-only
// declaration marks them for a read-only mount.
func TestNewGlobMatchingDirectories__ReportsDynamicAndReadOnlyRoots(t *testing.T) {
	base := t.TempDir()
	for _, name := range []string{"one", "two"} {
		if err := os.Mkdir(filepath.Join(base, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	set, err := New([]string{"  ", base + "/*"}, true)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(base, "one"), filepath.Join(base, "two")}
	if got := set.GlobRoots(); !reflect.DeepEqual(got, want) {
		t.Errorf("glob roots = %v, want %v", got, want)
	}
	if got := set.ReadOnlyRoots(); !reflect.DeepEqual(got, want) {
		t.Errorf("read-only roots = %v, want %v", got, want)
	}
}

// A glob only selects real directories. Regular files, symlinks (even ones
// pointing at a directory), and dangling links are diagnosed and ignored; the
// target of a symlink must never become a root of its own.
func TestNewGlobNonDirectories__IgnoredWithRuleAndPathDiagnostic(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "one"), 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "plain")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(base, "dangling")
	if err := os.Symlink(filepath.Join(base, "absent"), dangling); err != nil {
		t.Fatal(err)
	}
	glob := filepath.Join(base, "*")
	set, err := New([]string{glob}, false)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := set.GlobRoots(), []string{filepath.Join(base, "one")}; !reflect.DeepEqual(got, want) {
		t.Errorf("glob roots = %v, want %v", got, want)
	}
	if got := set.Roots(); reflect.DeepEqual(got, []string{outside}) || containsString(got, outside) {
		t.Errorf("symlink target became a root: %v", got)
	}
	warnings := set.Warnings()
	if len(warnings) != 3 {
		t.Fatalf("warnings = %q, want one per ignored match", warnings)
	}
	for _, path := range []string{file, link, dangling} {
		want := NonDirectoryGlobWarning(glob, path)
		if !containsString(warnings, want) {
			t.Errorf("warnings = %q, missing %q", warnings, want)
		}
	}
}

func TestGlobWarnings__SurviveSetTransformsAndDedupe(t *testing.T) {
	base := t.TempDir()
	file := filepath.Join(base, "plain")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	glob := filepath.Join(base, "*")
	set, err := New([]string{glob}, false)
	if err != nil {
		t.Fatal(err)
	}
	want := NonDirectoryGlobWarning(glob, file)
	for name, got := range map[string]*Set{
		"With":                set.With(set),
		"WithReadOnly":        set.WithReadOnly(map[string]bool{}),
		"WithResolvedAnchors": set.WithResolvedAnchors(),
		"WithPatterns":        set.WithPatterns(nil),
	} {
		warnings := got.Warnings()
		if len(warnings) != 1 || warnings[0] != want {
			t.Errorf("%s warnings = %q, want [%q]", name, warnings, want)
		}
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// mergePatterns is called with an older and a newer rule list; the first entry
// for a glob survives, a read-only declaration wins, and missing anchors are
// filled from the duplicate rather than dropped.
func TestMergePatternsDuplicateGlob__FillsAnchorsAndKeepsOneEntry(t *testing.T) {
	merged := mergePatterns(
		[]Pattern{{Glob: "/state/*"}},
		[]Pattern{{Glob: "/state/*", Anchor: "/state", AnchorResolved: "/real/state", ReadOnly: true}},
	)
	if len(merged) != 1 {
		t.Fatalf("merged = %+v, want one entry", merged)
	}
	got := merged[0]
	if !got.ReadOnly || got.Anchor != "/state" || got.AnchorResolved != "/real/state" {
		t.Fatalf("merged entry = %+v", got)
	}
}

func TestPatternAnchor__NamesDirectoryBeforeFirstMetacharacter(t *testing.T) {
	cases := []struct{ glob, want string }{
		{"/work/project", "/work"},
		{"/work/*/cache", "/work"},
		{"/*", "/"},
		{"/work/pro*", "/work"},
	}
	for _, c := range cases {
		if got := patternAnchor(c.glob); got != c.want {
			t.Errorf("patternAnchor(%q) = %q, want %q", c.glob, got, c.want)
		}
	}
}

// Canonical answers for a pattern even when it was never frozen or cannot be
// resolved, and it must not rewrite a pattern whose anchor is already real.
func TestPatternCanonicalUnfrozenOrUnresolvable__ReturnsUsablePattern(t *testing.T) {
	unfrozen := Pattern{Glob: "/work/*/c"}
	if got := unfrozen.Canonical(); got != unfrozen {
		t.Errorf("pattern without an anchor changed: %+v", got)
	}
	rooted := Pattern{Glob: "/*/c", Anchor: "/"}
	if got := rooted.Canonical(); got != rooted {
		t.Errorf("root-anchored pattern changed: %+v", got)
	}
	// A symlink loop makes the anchor unresolvable; the configured spelling
	// is still the best answer and must be returned rather than emptied.
	loopDir := t.TempDir()
	if err := os.Symlink("loop", filepath.Join(loopDir, "loop")); err != nil {
		t.Fatal(err)
	}
	unresolvable := Pattern{Glob: filepath.Join(loopDir, "loop", "*")}
	unresolvable.Anchor = filepath.Join(loopDir, "loop")
	if got := unresolvable.Canonical(); got.Glob != unresolvable.Glob || got.Anchor != unresolvable.Anchor {
		t.Errorf("unresolvable pattern = %+v, want the configured spelling", got)
	}
}

func TestJoinLiteralGlob__LeavesBareAnchorAndAttachesRootSuffix(t *testing.T) {
	if got := joinLiteralGlob("/real/state/", ""); got != "/real/state" {
		t.Errorf("bare anchor = %q", got)
	}
	if got := joinLiteralGlob("/", "/suffix/*"); got != "/suffix/*" {
		t.Errorf("root anchor = %q", got)
	}
	if got := joinLiteralGlob("/real", "suffix/*"); got != "/real/suffix/*" {
		t.Errorf("joined = %q", got)
	}
}

// ResolveExisting resolves the longest existing prefix and rejoins the missing
// tail; an existing non-directory error (a symlink loop) is reported instead
// of being mistaken for a missing path.
func TestResolveExistingSymlinkLoop__ReturnsError(t *testing.T) {
	dir := t.TempDir()
	loop := filepath.Join(dir, "loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveExisting(filepath.Join(loop, "tail")); err == nil {
		t.Fatal("symlink loop resolved silently")
	}
	if got, err := ResolveExisting(filepath.Join(dir, "missing", "tail")); err != nil || got != filepath.Join(dir, "missing", "tail") {
		t.Fatalf("missing tail = %q, %v", got, err)
	}
}

// Intersects has to answer for the degenerate pattern and for the root before
// it looks at components, and a malformed suffix component must not match.
func TestPatternIntersectsDegenerateInputs__AnsweredWithoutMatching(t *testing.T) {
	if (Pattern{}).Intersects("/work") {
		t.Error("empty pattern intersects a tree")
	}
	if (Pattern{Glob: "/work/*"}).Intersects("relative") {
		t.Error("relative tree matched an absolute pattern")
	}
	if !(Pattern{Glob: "/work/*"}).Intersects("/") {
		t.Error("root is not intersected by an absolute pattern")
	}
	malformed := Pattern{Glob: "/a/[x/*", Anchor: "."}
	if malformed.Intersects("/a/b") {
		t.Error("malformed glob component matched a descendant")
	}
}

// A pattern written without a literal anchor is anchored from its glob, which
// is what lets a caller pass a Pattern assembled from configuration only.
func TestPatternIntersectsWithoutAnchor__UsesGlobAnchor(t *testing.T) {
	p := Pattern{Glob: "/work/*/codex-home"}
	if !p.Intersects("/work/project/codex-home") {
		t.Error("pattern without an explicit anchor did not match its own tree")
	}
	if p.Intersects("/work/project/other") {
		t.Error("pattern matched a sibling name")
	}
}

func TestSortRulesEqualLength__OrdersLexically(t *testing.T) {
	set, err := New([]string{"/b", "/a"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := set.Roots(); !reflect.DeepEqual(got, []string{"/a", "/b"}) {
		t.Fatalf("roots = %v, want lexical order for equal lengths", got)
	}
}

// The nil receiver is the "no paths configured" case, and With is the merge
// used when two declarations contribute trees.
func TestNilSetAccessors__AnswerEmpty(t *testing.T) {
	var set *Set
	if set.With(&Set{}) == nil || set.With(nil) != nil {
		t.Error("With on a nil set did not return the other side")
	}
	if set.WithReadOnly(map[string]bool{}) != nil {
		t.Error("WithReadOnly on a nil set returned a set")
	}
	if set.Roots() != nil || set.GlobRoots() != nil || set.ReadOnlyRoots() != nil || set.Patterns() != nil || set.Warnings() != nil {
		t.Error("nil set reported roots or patterns")
	}
	if local, readOnly := set.Match("/x"); local || readOnly {
		t.Error("nil set matched a path")
	}
	if set.WithResolvedAnchors() != nil {
		t.Error("WithResolvedAnchors on a nil set returned a set")
	}
	if got := set.WithPatterns([]Pattern{{Glob: "/g", Anchor: "/"}}); got == nil || len(got.Patterns()) != 1 {
		t.Errorf("WithPatterns on a nil set = %+v", got)
	}
}

// With returns the existing set unchanged when there is nothing to merge, so a
// caller can pass an optional set without a conditional.
func TestWithNilOther__ReturnsReceiver(t *testing.T) {
	set, err := New([]string{"/work"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := set.With(nil); got != set {
		t.Errorf("With(nil) = %+v, want the receiver", got)
	}
	if got := (*Set)(nil).With(set); got != set {
		t.Errorf("nil.With(set) = %+v, want the argument", got)
	}
}

// WithResolvedAnchors freezes every pattern boundary that can be resolved,
// skipping patterns without an anchor and those that cannot be resolved now.
func TestWithResolvedAnchors__FreezesResolvablePatternsOnly(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(real, alias); err != nil {
		t.Fatal(err)
	}
	loop := filepath.Join(dir, "loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	set := &Set{patterns: []Pattern{
		{Glob: "/no-anchor/*"},
		{Glob: alias + "/*", Anchor: alias},
		{Glob: loop + "/*", Anchor: loop},
	}}
	frozen := set.WithResolvedAnchors()
	patterns := frozen.Patterns()
	if patterns[0].AnchorResolved != "" {
		t.Errorf("pattern without an anchor gained one: %+v", patterns[0])
	}
	if patterns[1].AnchorResolved != real {
		t.Errorf("alias anchor = %q, want %q", patterns[1].AnchorResolved, real)
	}
	if patterns[2].AnchorResolved != "" {
		t.Errorf("unresolvable anchor was frozen: %+v", patterns[2])
	}
}

// globSuffix splits a glob at its anchor boundary; the fallback matters for a
// literal directory name that merely shares the anchor's prefix text.
func TestGlobSuffix__StripsAnchorBoundary(t *testing.T) {
	cases := []struct{ glob, anchor, want string }{
		{"/work/*", "/", "work/*"},
		{"/work", "/work", ""},
		{"/work/a", "/work", "a"},
		{"/workx/a", "/work", "x/a"},
	}
	for _, c := range cases {
		if got := globSuffix(c.glob, c.anchor); got != c.want {
			t.Errorf("globSuffix(%q, %q) = %q, want %q", c.glob, c.anchor, got, c.want)
		}
	}
}
