package paths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewExclusions__RejectsRelativeAndMalformedEntries(t *testing.T) {
	for _, c := range []struct {
		pattern string
		want    string
	}{
		{"skills", `path "skills" is not absolute`},
		{"/tasks/[/home", `bad pattern "/tasks/[/home"`},
	} {
		if _, err := NewExclusions([]string{c.pattern}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("NewExclusions(%q) error = %v, want %q", c.pattern, err, c.want)
		}
	}
}

func TestNewExclusions__GlobAttachesLiteralSuffixWithoutHostDirectory(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "tasks", "r", "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	pattern := filepath.Join(base, "tasks", "*", "home", "skills")
	excl, err := NewExclusions([]string{pattern})
	if err != nil {
		t.Fatal(err)
	}
	roots := excl.Roots()
	want := filepath.Join(home, "skills")
	if len(roots) != 1 || roots[0] != want {
		t.Fatalf("Roots() = %v, want [%s]", roots, want)
	}
	if _, err := os.Stat(want); !os.IsNotExist(err) {
		t.Fatalf("suffix directory exists on host: %v", err)
	}
	patterns := excl.Patterns()
	if len(patterns) != 1 || !patterns[0].Glob || patterns[0].Path != pattern {
		t.Fatalf("Patterns() = %+v", patterns)
	}
}

func TestNewExclusions__LiteralEntryAndEmptyList(t *testing.T) {
	empty, err := NewExclusions([]string{"", "   "})
	if err != nil {
		t.Fatal(err)
	}
	if len(empty.Patterns()) != 0 || len(empty.Roots()) != 0 {
		t.Fatalf("empty list produced entries: %+v", empty)
	}
	excl, err := NewExclusions([]string{"/outside", "/outside/"})
	if err != nil {
		t.Fatal(err)
	}
	patterns := excl.Patterns()
	if len(patterns) != 1 || patterns[0].Glob || patterns[0].Path != "/outside" {
		t.Fatalf("Patterns() = %+v", patterns)
	}
	roots := excl.Roots()
	if len(roots) != 1 || roots[0] != "/outside" {
		t.Fatalf("Roots() = %v", roots)
	}
}

func TestExclusionsWith__MergesAndDeduplicates(t *testing.T) {
	a, err := NewExclusions([]string{"/a", "/shared"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewExclusions([]string{"/b", "/shared"})
	if err != nil {
		t.Fatal(err)
	}
	merged := a.With(b)
	if len(merged.Patterns()) != 3 {
		t.Fatalf("merged patterns = %+v", merged.Patterns())
	}
	if len(merged.Roots()) != 3 {
		t.Fatalf("merged roots = %v", merged.Roots())
	}
	var nilSet *Exclusions
	if nilSet.With(a) != a || a.With(nil) != a {
		t.Fatal("nil merge did not preserve the other side")
	}
	if nilSet.Patterns() != nil || nilSet.Roots() != nil {
		t.Fatal("nil exclusions returned entries")
	}
}

func TestPatternMayMatchBelow__OnlyStrictDescendants(t *testing.T) {
	for _, c := range []struct {
		glob string
		tree string
		want bool
	}{
		{"/tasks/*/home/tie", "/tasks/r/home", true},
		{"/tasks/*/home/tie", "/tasks/r/home/tie", false},
		{"/tasks/*/home/tie", "/tasks/r", true},
		{"/tasks/*/home/tie", "/other", false},
		{"/tasks/*/home/tie", "/", true},
	} {
		pat := Pattern{Glob: c.glob, Anchor: patternAnchor(c.glob)}
		if got := pat.MayMatchBelow(c.tree); got != c.want {
			t.Fatalf("MayMatchBelow(%q, %q) = %v, want %v", c.glob, c.tree, got, c.want)
		}
	}
}
