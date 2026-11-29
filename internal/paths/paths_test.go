package paths

import "testing"

func TestMatchNestedTakesPrecedence(t *testing.T) {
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

func TestRelativeRejected(t *testing.T) {
	if _, err := New([]string{"relative/path"}, false); err == nil {
		t.Fatal("relative path accepted")
	}
}

func TestMissingEntryStillMatches(t *testing.T) {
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
func TestWithReadOnlyKeepsPrecedence(t *testing.T) {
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

func TestWithAddsRulesAndKeepsReadOnlyPrecedence(t *testing.T) {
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
