package paths

import (
	"reflect"
	"testing"
)

func TestResolvers__MatchOnlyExactPathAndStayReadOnly(t *testing.T) {
	set := (&Set{}).WithResolvers(DefaultResolverPaths())
	for _, tc := range []struct {
		path     string
		local    bool
		readOnly bool
	}{
		{"/etc/hosts", true, true},
		{"/etc/resolv.conf", true, true},
		{"/etc/hosts/child", false, false},
		{"/etc/passwd", false, false},
	} {
		local, readOnly := set.Match(tc.path)
		if local != tc.local || readOnly != tc.readOnly {
			t.Errorf("%s: local=%v readOnly=%v, want %v/%v", tc.path, local, readOnly, tc.local, tc.readOnly)
		}
		if set.IsLocal(tc.path) != tc.local || set.Writable(tc.path) != (tc.local && !tc.readOnly) {
			t.Errorf("%s: IsLocal/Writable disagree with Match", tc.path)
		}
	}
	if roots := set.Roots(); len(roots) != 0 {
		t.Fatalf("resolvers leaked into tree roots: %v", roots)
	}
}

func TestResolvers__SurviveSetTransformsAndMerge(t *testing.T) {
	base, err := New([]string{"/work"}, false)
	if err != nil {
		t.Fatal(err)
	}
	base = base.WithResolvers([]string{"/etc/resolv.conf", "/etc/hosts", "/etc/hosts", "/etc/../etc/resolv.conf"})
	want := []string{"/etc/hosts", "/etc/resolv.conf"}
	if got := base.Resolvers(); !reflect.DeepEqual(got, want) {
		t.Fatalf("resolvers = %v, want %v", got, want)
	}
	for name, got := range map[string]*Set{
		"with-readonly":         base.WithReadOnly(map[string]bool{"/work": true}),
		"with-resolved-anchors": base.WithResolvedAnchors(),
		"with-patterns":         base.WithPatterns(nil),
		"with-other":            base.With((&Set{}).WithResolvers([]string{"/etc/issue"})),
	} {
		if !reflect.DeepEqual(got.Resolvers(), want) && name != "with-other" {
			t.Errorf("%s lost resolvers: %v", name, got.Resolvers())
		}
		if name == "with-other" {
			wantMerged := []string{"/etc/hosts", "/etc/issue", "/etc/resolv.conf"}
			if !reflect.DeepEqual(got.Resolvers(), wantMerged) {
				t.Errorf("%s resolvers = %v, want %v", name, got.Resolvers(), wantMerged)
			}
		}
	}
}

func TestResolvers__NilSetAccessors(t *testing.T) {
	var set *Set
	if got := set.Resolvers(); len(got) != 0 {
		t.Fatalf("nil resolvers = %v", got)
	}
	got := set.WithResolvers([]string{"/etc/hosts"})
	if !reflect.DeepEqual(got.Resolvers(), []string{"/etc/hosts"}) {
		t.Fatalf("nil set with resolvers = %v", got.Resolvers())
	}
}
