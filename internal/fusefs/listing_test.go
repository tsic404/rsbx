package fusefs

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"rsbx/internal/proto"
)

// Readdir on a file names ENOTDIR instead of returning an empty stream.
func TestReaddirOnFile__ReturnsENOTDIR(t *testing.T) {
	remote := covDaemon(t)
	daemonFile(t, remote, "/proj/file", []byte("x"), 0o600)
	node, _ := covLookup(t, covRoot(t, &Layout{}, remote), "/proj/file")
	if _, errno := node.Readdir(context.Background()); errno != syscall.ENOTDIR {
		t.Fatalf("readdir of a file = %v, want ENOTDIR", errno)
	}
}

// A host listing reports the type bits of a symlink, a directory and a regular
// file from the dirent itself.
func TestHostListing__ReportsEachEntryType(t *testing.T) {
	dir := t.TempDir()
	covWriteHost(t, dir, "file", []byte("x"), 0o600)
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("file", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	node, _ := covLookup(t, root, dir)
	for name, want := range map[string]uint32{
		"file": proto.SIFREG,
		"sub":  proto.SIFDIR,
		"link": proto.SIFLNK,
	} {
		mode, ok := listedMode(t, node, name)
		if !ok || kind(mode) != want {
			t.Fatalf("%s listed mode = %#o (present %v), want %#o", name, mode, ok, want)
		}
	}
}

// A union listing replaces the daemon's entry for a name this view owns with
// the host entry, so a directory is not advertised as a daemon file.
func TestUnionListing__ReplacesDaemonEntryWithHostEntry(t *testing.T) {
	base := t.TempDir()
	local := filepath.Join(base, "localtree")
	if err := os.Mkdir(local, 0o755); err != nil {
		t.Fatal(err)
	}
	remote := covDaemon(t)
	daemonFile(t, remote, filepath.Join(base, "localtree"), []byte("daemon"), 0o600)
	if err := os.MkdirAll(remote.host(base), 0o755); err != nil {
		t.Fatal(err)
	}
	root := covRoot(t, &Layout{Local: staticLocal{roots: []string{local}}, HostDirs: map[string]bool{base: true}}, remote)
	node, _ := covLookup(t, root, base)
	mode, ok := listedMode(t, node, "localtree")
	if !ok {
		t.Fatal("union listing dropped the declared local name")
	}
	if kind(mode) != proto.SIFDIR || mode&0o7777 != 0o755 {
		t.Fatalf("union listing served mode %#o, want the host directory's S_IFDIR|0755", mode)
	}
}

// A listing reply older than a retained child answer does not replace it.
func TestRetainListing__KeepsNewerChildAnswer(t *testing.T) {
	st := covState(t, &Layout{})
	sent := st.beginRequest()
	id := dirID{dev: 1, ino: 10}
	st.retainResolve("/d/x", backing{kind: sourceRemote, attr: proto.Attr{Mode: proto.SIFREG, Ino: 7}}, false, false, sent)
	older := freshness{epoch: st.epoch, seq: sent.seq - 1}
	st.retainListing(id, "/d", []proto.DirEntry{{Name: "x", Mode: proto.SIFREG, Attr: proto.Attr{Mode: proto.SIFREG, Ino: 9}}}, false, older)
	got, ok := st.retainedResolve("/d/x")
	if !ok || got.attr.Ino != 7 {
		t.Fatalf("an older listing reply replaced the newer child answer: ino=%d ok=%v", got.attr.Ino, ok)
	}
}

// Repeated separators are skipped by the tree walk and by the parent creator.
func TestLocalTreeEmptyComponents__AreSkipped(t *testing.T) {
	base := t.TempDir()
	tree := openLocalTree(base, false)
	if tree.err != nil {
		t.Fatal(tree.err)
	}
	defer tree.fd.Close()
	if err := os.Mkdir(filepath.Join(base, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	parent, name, err := tree.parent("dir//leaf")
	if err != nil || name != "leaf" {
		t.Fatalf("parent(dir//leaf) = %q, %v", name, err)
	}
	parent.Close()
	if err := tree.ensureParent("dir//leaf"); err != nil {
		t.Fatalf("ensureParent(dir//leaf) = %v", err)
	}
	if fi, err := os.Stat(filepath.Join(base, "dir")); err != nil || !fi.IsDir() {
		t.Fatalf("ensureParent did not create dir: %v", err)
	}
}
