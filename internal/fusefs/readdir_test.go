package fusefs

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"rsbx/internal/proto"
)

// listedSequence reports every name a listing hands out, in order and without
// collapsing duplicates: a listing that repeats a name is as wrong as one that
// drops it, and the callers that reveal it (ls, globs) do not deduplicate.
func listedSequence(t *testing.T, node *Node) []string {
	t.Helper()
	stream, errno := node.Readdir(context.Background())
	if errno != 0 {
		t.Fatalf("readdir %s: %v", node.currentPath(), errno)
	}
	defer stream.Close()
	var names []string
	for stream.HasNext() {
		entry, errno := stream.Next()
		if errno != 0 {
			t.Fatalf("readdir entry: %v", errno)
		}
		names = append(names, entry.Name)
	}
	return names
}

func opCalls(remote *mappedRemote, op byte) int {
	count := 0
	for _, request := range remote.calls {
		if request.Op == op {
			count++
		}
	}
	return count
}

// A listing that hides a name for a local source is held by the view for the
// same second as the daemon's answer it was built from. Merging must therefore
// leave the stored listing untouched: when the merge shortened it in place, the
// next read of that directory repeated the entries that shifted down, and the
// duplicate survived every later read inside the window.
func TestDynamicShadowedListing__RepeatedListingKeepsDaemonNamesOnce(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "proj")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	root, remote := sourceRoot(t, &Layout{
		DynamicLocal: []DynamicPattern{{Glob: filepath.Join(dir, "claimed-*")}},
	})
	// The claimed name belongs to a glob whose local backing does not exist, so
	// the listing hides it without adding a replacement; the plain name is the
	// daemon's, and nothing may change what is served for it.
	daemonFile(t, remote, filepath.Join(dir, "claimed-one"), []byte("claimed"), 0o644)
	daemonFile(t, remote, filepath.Join(dir, "plain"), []byte("plain"), 0o644)
	parent, _ := lookupNode(t, root, dir)

	first := listedSequence(t, parent)
	second := listedSequence(t, parent)
	if !slices.Equal(first, []string{"plain"}) {
		t.Fatalf("first listing = %v, want [plain] (the claimed name has no local backing)", first)
	}
	if !slices.Equal(second, first) {
		t.Fatalf("second listing = %v, first = %v: a merge must not rewrite the retained listing", second, first)
	}
}

// The streamed listing owns the daemon descriptor it opened. A caller that
// reads every name and closes the stream must leave exactly one close, and
// closing twice must not send a second one.
func TestReaddirStream__ClosesDaemonDirectoryHandleOnce(t *testing.T) {
	root, remote := sourceRoot(t, &Layout{})
	daemonFile(t, remote, "/proj/one", []byte("1"), 0o644)
	daemonFile(t, remote, "/proj/two", []byte("2"), 0o644)
	node, _ := lookupNode(t, root, "/proj")

	before := opCalls(remote, proto.FxClose)
	stream, errno := node.Readdir(context.Background())
	if errno != 0 {
		t.Fatalf("readdir: %v", errno)
	}
	var names []string
	for stream.HasNext() {
		entry, errno := stream.Next()
		if errno != 0 {
			t.Fatalf("readdir entry: %v", errno)
		}
		names = append(names, entry.Name)
	}
	if !slices.Equal(names, []string{"one", "two"}) {
		t.Fatalf("listing = %v, want [one two]", names)
	}
	stream.Close()
	stream.Close()
	if got := opCalls(remote, proto.FxClose) - before; got != 1 {
		t.Fatalf("daemon closes = %d, want exactly 1", got)
	}
}

// The daemon lists in directory order, and the view serves that listing as it
// stored it. A directory this view overrides nothing in must still hand names
// out in name order on the first read and on every read inside the window.
func TestRemoteListingWithoutOverlay__KeepsNameOrderAcrossRepeatedReads(t *testing.T) {
	root, remote := sourceRoot(t, &Layout{})
	for _, name := range []string{"c", "a", "b"} {
		daemonFile(t, remote, "/proj/"+name, []byte(name), 0o644)
	}
	parent, _ := lookupNode(t, root, "/proj")

	want := []string{"a", "b", "c"}
	first := listedSequence(t, parent)
	if !slices.Equal(first, want) {
		t.Fatalf("first listing = %v, want %v", first, want)
	}
	if second := listedSequence(t, parent); !slices.Equal(second, want) {
		t.Fatalf("second listing = %v, want %v", second, want)
	}
}
