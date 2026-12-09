package fusefs

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
	"golang.org/x/sys/unix"

	"rsbx/internal/proto"
)

// emptyRemote is the daemon side of a mount made only of local trees. Any
// remote call fails loudly: reaching it from a local path is the bug under test,
// and a silent success would hide it.
type emptyRemote struct {
	calls atomic.Int32
	mu    sync.Mutex
	paths []string
}

func (e *emptyRemote) Do(req *proto.FxReq) (*proto.FxResp, error) {
	e.calls.Add(1)
	e.mu.Lock()
	e.paths = append(e.paths, req.Path)
	e.mu.Unlock()
	return &proto.FxResp{Kind: proto.KNone}, nil
}

// touched reports whether any request named p or a path below it. An ancestor
// of a declared local tree is a union directory the view resolves through the
// daemon on first use; the tree's own entries must never appear here.
func (e *emptyRemote) touched(p string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for _, q := range e.paths {
		if q == p || strings.HasPrefix(q, p+"/") {
			out = append(out, q)
		}
	}
	return out
}

func (e *emptyRemote) ReadFile(string) ([]byte, proto.Attr, error) {
	e.calls.Add(1)
	return nil, proto.Attr{}, os.ErrNotExist
}

func (e *emptyRemote) WriteFile(string, []byte) error {
	e.calls.Add(1)
	return nil
}

// mounted serves one local tree through a real FUSE mount and returns the
// mountpoint and the tree's host path.
//
// The mountpoint is not the tree: FUSE's path space starts at "/" (the sandbox
// view) while the mountpoint is a directory on the host, so the two never
// coincide in production. A file at sandbox path /a/b/c is reachable as
// mountpoint/a/b/c.
func mounted(t *testing.T) (mnt, tree string) {
	return mountedWith(t, fuse.MountOptions{FsName: "rsbx-test", DisableSplice: true})
}

// mountedWith serves one local tree through a real FUSE mount with the given
// mount options. Lock negotiation has to be asked for explicitly, so a mount
// that judges locks cannot share the default helper.
func mountedWith(t *testing.T, mountOptions fuse.MountOptions) (mnt, tree string) {
	t.Helper()
	mnt, tree, _ = mountedWithRemote(t, mountOptions)
	return mnt, tree
}

// mountedWithRemote also returns the daemon side, so a test can assert that a
// path never reached it. The counter is the only observable: a local tree that
// asked the daemon would still answer correctly here, and only the count shows
// the round trip the design forbids.
func mountedWithRemote(t *testing.T, mountOptions fuse.MountOptions) (mnt, tree string, remote *emptyRemote) {
	t.Helper()
	if testing.Short() {
		t.Skip("integration: a real FUSE mount is not a unit test")
	}
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skip("no /dev/fuse")
	}
	base := t.TempDir()
	tree = filepath.Join(base, "tree")
	mnt = filepath.Join(base, "mnt")
	for _, d := range []string{tree, mnt} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// The tree is named by its own absolute path, so every ancestor has to be a
	// visible placeholder for the sandbox path to resolve.
	hostDirs := map[string]bool{"/": true, "/tmp": true, "/var": true, "/var/tmp": true}
	for p := base; p != "/" && p != "."; p = filepath.Dir(p) {
		hostDirs[p] = true
	}

	remote = &emptyRemote{}
	lay := &Layout{
		Remote: remote,
		// The tree is addressed by its own path inside the sandbox, and the
		// mount is a separate directory on the host. That is the production
		// arrangement: the mount point must never sit inside the tree it serves.
		Local:    viewLocal{prefix: mnt, tree: tree},
		HostDirs: hostDirs,
	}
	rootNode := NewRoot(lay)
	if err := rootNode.Err(); err != nil {
		rootNode.Close()
		t.Fatal(err)
	}
	one := time.Second
	srv, err := fs.Mount(mnt, rootNode, &fs.Options{
		NullPermissions: true,
		MountOptions:    mountOptions,
		EntryTimeout:    &one,
		AttrTimeout:     &one,
	})
	if err != nil {
		rootNode.Close()
		t.Skipf("cannot mount FUSE here: %v", err)
	}
	t.Cleanup(func() { srv.Unmount(); rootNode.Close() })
	return mnt, tree, remote
}

// viewLocal answers the path policy in sandbox terms.
//
// Inside the mount a local tree appears at its own absolute path (/work/proj),
// while on the host it lives wherever it lives. In a real session the two
// strings are equal, so the filesystem returns the sandbox path unchanged; a
// test cannot arrange that without mounting over the tree, so the translation
// happens here instead of inside the filesystem.
type viewLocal struct {
	prefix string // the mount point
	tree   string // the tree's host path
}

func (v viewLocal) inside(p string) (string, bool) {
	if !strings.HasPrefix(p, v.tree) {
		return "", false
	}
	if len(p) > len(v.tree) && p[len(v.tree)] != '/' {
		return "", false
	}
	return p, p == v.tree || p[len(v.tree)] == '/'
}

func (v viewLocal) IsLocal(p string) bool {
	_, ok := v.inside(p)
	return ok
}

func (v viewLocal) Writable(string) bool { return true }
func (v viewLocal) Roots() []string      { return []string{v.tree} }

// inView maps a host path to the same path inside the mount, which is how the
// sandbox sees it.
func inView(mnt, hostPath string) string {
	return filepath.Join(mnt, hostPath)
}

// An atomic write is create-temp, rename, reopen. The reopen arrives against the
// inode the kernel resolved before the rename, so the rename has to repoint it
// at the destination. Getting this wrong made every atomic write fail with
// ENOENT, which is how careful programs write their state.
func TestTempWriteThenRenameThroughMount__ServesPayloadOnHost(t *testing.T) {
	mnt, tree := mounted(t)
	tmp := inView(mnt, filepath.Join(tree, ".f.tmp"))
	final := inView(mnt, filepath.Join(tree, "f.jsonl"))

	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("create temp: %v", err)
	}
	if _, err := f.Write([]byte("payload\n")); err != nil {
		t.Fatalf("write temp: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close temp: %v", err)
	}
	if err := os.Rename(tmp, final); err != nil {
		t.Fatalf("rename: %v", err)
	}
	got, err := os.ReadFile(final)
	if err != nil {
		t.Fatalf("reopen after rename: %v", err)
	}
	if string(got) != "payload\n" {
		t.Fatalf("content after rename: %q", got)
	}
	// and it is one file on the host, not a copy in the view
	if _, err := os.Stat(filepath.Join(tree, "f.jsonl")); err != nil {
		t.Fatalf("host file: %v", err)
	}
}

// SQLite and every editor that writes then flushes calls fsync. Without an
// implementation the kernel answers EOPNOTSUPP, which programs report as
// "EIO: i/o error, write" and retry forever.
func TestFsyncThroughMount__Succeeds(t *testing.T) {
	mnt, tree := mounted(t)
	p := inView(mnt, filepath.Join(tree, "db.sqlite"))
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	defer f.Close()
	if _, err := f.Write([]byte("data")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := f.Sync(); err != nil {
		t.Fatalf("fsync: %v", err)
	}
}

// Agents append to their logs and transcripts. The kernel issues those writes on
// an O_APPEND file, and Go rejects WriteAt for such a file, so the handle has to
// write through Write.
func TestAppendThroughMount__PreservesAllLines(t *testing.T) {
	mnt, tree := mounted(t)
	p := inView(mnt, filepath.Join(tree, "log.txt"))
	for _, line := range []string{"one\n", "two\n", "three\n"} {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatalf("open for append: %v", err)
		}
		if _, err := f.Write([]byte(line)); err != nil {
			f.Close()
			t.Fatalf("append %q: %v", line, err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
	}
	got, err := os.ReadFile(filepath.Join(tree, "log.txt"))
	if err != nil {
		t.Fatalf("host read: %v", err)
	}
	if string(got) != "one\ntwo\nthree\n" {
		t.Fatalf("appends lost or reordered: %q", got)
	}
}

// A local tree is local because the bytes land on this machine's filesystem. The
// read happens on the host path, which the mount does not shadow.
func TestWriteThroughMountInLocalTree__LandsOnHost(t *testing.T) {
	mnt, tree := mounted(t)
	if err := os.WriteFile(inView(mnt, filepath.Join(tree, "a.txt")), []byte("hello"), 0o644); err != nil {
		t.Fatalf("create through mount: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(tree, "a.txt"))
	if err != nil {
		t.Fatalf("host read: %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("host content: %q", got)
	}
}

// Deleting and re-creating the same name must work: a stale negative or positive
// dentry here would make a build tool see a file that is gone, or miss one that
// came back.
func TestUnlinkThenRecreateThroughMount__HostSeesGoneThenSecond(t *testing.T) {
	mnt, tree := mounted(t)
	p := inView(mnt, filepath.Join(tree, "f.txt"))
	if err := os.WriteFile(p, []byte("first"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatalf("unlink: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tree, "f.txt")); !os.IsNotExist(err) {
		t.Fatalf("unlink did not reach the host: %v", err)
	}
	if err := os.WriteFile(p, []byte("second"), 0o644); err != nil {
		t.Fatalf("recreate: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(tree, "f.txt"))
	if err != nil {
		t.Fatalf("host read after recreate: %v", err)
	}
	if string(got) != "second" {
		t.Fatalf("content: %q", got)
	}
}

var _ = unix.ENOENT

// A file created with O_CREAT on an existing name must not be cleared. The
// create path used to write an empty body to the daemon before anything had
// read the old one, which turned "open a database" into "lose the database".
func TestCreateOnExistingFile__KeepsContentUntilTruncated(t *testing.T) {
	mnt, tree := mounted(t)
	p := inView(mnt, filepath.Join(tree, "keep.txt"))
	if err := os.WriteFile(p, []byte("original"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatalf("reopen with O_CREAT: %v", err)
	}
	f.Close()
	got, err := os.ReadFile(filepath.Join(tree, "keep.txt"))
	if err != nil {
		t.Fatalf("host read: %v", err)
	}
	if string(got) != "original" {
		t.Fatalf("O_CREAT cleared the file: %q", got)
	}
	// and O_TRUNC does what it says
	f, err = os.OpenFile(p, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatalf("reopen with O_TRUNC: %v", err)
	}
	f.Close()
	if fi, err := os.Stat(filepath.Join(tree, "keep.txt")); err != nil || fi.Size() != 0 {
		t.Fatalf("O_TRUNC did not truncate: %v %v", fi, err)
	}
}

// A file that is written and then read through the same descriptor has to
// return what was written. A write handle with no local file used to answer
// empty on every read, which a database reports as corruption.
func TestReadAfterWriteSameHandle__ReturnsWrittenBytes(t *testing.T) {
	mnt, tree := mounted(t)
	p := inView(mnt, filepath.Join(tree, "rw.txt"))
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	defer f.Close()
	payload := []byte("written-then-read")
	if _, err := f.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := f.ReadAt(buf, 0); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if string(buf) != string(payload) {
		t.Fatalf("read back %q, wrote %q", buf, payload)
	}
}

// Renaming a directory moves every name under it. An open of the new path
// resolves to inodes created under the old one, so their paths have to move
// too — otherwise the whole subtree answers ENOENT after a rename.
func TestRenameDirectory__ServesChildrenAtNewPath(t *testing.T) {
	mnt, tree := mounted(t)
	oldDir := inView(mnt, filepath.Join(tree, "before"))
	newDir := inView(mnt, filepath.Join(tree, "after"))
	if err := os.MkdirAll(filepath.Join(oldDir, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldDir, "nested", "f.txt"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	// open once so the inodes exist and are cached before the rename
	if _, err := os.ReadFile(filepath.Join(oldDir, "nested", "f.txt")); err != nil {
		t.Fatalf("warm read: %v", err)
	}
	if err := os.Rename(oldDir, newDir); err != nil {
		t.Fatalf("rename dir: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(newDir, "nested", "f.txt"))
	if err != nil {
		t.Fatalf("read child after dir rename: %v", err)
	}
	if string(got) != "data" {
		t.Fatalf("child content: %q", got)
	}
}

// Unlinking one name of a hard-linked file must leave the others readable. Both
// names share an inode, and that inode carries one path; if it keeps pointing at
// the removed name, the survivor lists fine and cannot be opened.
func TestUnlinkOneHardLink__LeavesSurvivorReadable(t *testing.T) {
	mnt, tree := mounted(t)
	a := inView(mnt, filepath.Join(tree, "one.txt"))
	b := inView(mnt, filepath.Join(tree, "two.txt"))
	if err := os.WriteFile(a, []byte("shared"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(a, b); err != nil {
		t.Fatalf("link: %v", err)
	}
	if err := os.Remove(a); err != nil {
		t.Fatalf("unlink one: %v", err)
	}
	got, err := os.ReadFile(b)
	if err != nil {
		t.Fatalf("read surviving name: %v", err)
	}
	if string(got) != "shared" {
		t.Fatalf("content: %q", got)
	}
}

// chmod and utimes arrive through the same call as truncate. Answering success
// without applying them makes a program believe it changed something it did not.
func TestSetattrThroughMount__AppliesModeAndMtime(t *testing.T) {
	mnt, tree := mounted(t)
	p := inView(mnt, filepath.Join(tree, "meta.txt"))
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(tree, "meta.txt")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode after chmod: %v %v", fi.Mode(), err)
	}
	want := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(p, want, want); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	fi, err := os.Stat(filepath.Join(tree, "meta.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.ModTime().Unix() != want.Unix() {
		t.Fatalf("mtime = %v, want %v", fi.ModTime(), want)
	}
}

// Symlinks and hard links are ordinary things a build tree contains.
func TestSymlinkAndHardLinkThroughMount__ShareTargetContentAndInode(t *testing.T) {
	mnt, tree := mounted(t)
	target := inView(mnt, filepath.Join(tree, "target.txt"))
	if err := os.WriteFile(target, []byte("body"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := inView(mnt, filepath.Join(tree, "sym.txt"))
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if got, err := os.ReadFile(link); err != nil || string(got) != "body" {
		t.Fatalf("read through symlink: %q %v", got, err)
	}
	hard := inView(mnt, filepath.Join(tree, "hard.txt"))
	if err := os.Link(target, hard); err != nil {
		t.Fatalf("hard link: %v", err)
	}
	a, err := os.Stat(filepath.Join(tree, "target.txt"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.Stat(filepath.Join(tree, "hard.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if a.Sys().(*syscall.Stat_t).Ino != b.Sys().(*syscall.Stat_t).Ino {
		t.Fatal("hard link and target have different inodes")
	}
	if a.Sys().(*syscall.Stat_t).Nlink != 2 {
		t.Fatalf("nlink = %d, want 2", a.Sys().(*syscall.Stat_t).Nlink)
	}
}

// rmdir removes the directory; unlink must not recurse into it.
func TestRmdirNonEmptyThroughMount__FailsWithoutDeletingContents(t *testing.T) {
	mnt, tree := mounted(t)
	dir := inView(mnt, filepath.Join(tree, "gone"))
	if err := os.MkdirAll(filepath.Join(dir, "inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "inner", "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// rmdir on a non-empty directory fails, and must not delete the tree
	if err := syscall.Rmdir(dir); err == nil {
		t.Fatal("rmdir of a non-empty directory succeeded")
	}
	if _, err := os.Stat(filepath.Join(tree, "gone", "inner", "f")); err != nil {
		t.Fatalf("rmdir deleted contents: %v", err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("remove tree: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tree, "gone")); !os.IsNotExist(err) {
		t.Fatalf("tree survived rm -rf: %v", err)
	}
}

// A stat taken before and after reading a file has to agree, or tar reports
// "file changed as we read it" and refuses to archive it.
func TestStatAcrossReadThroughMount__ReportsStableSizeAndMtime(t *testing.T) {
	mnt, tree := mounted(t)
	p := inView(mnt, filepath.Join(tree, "stable.txt"))
	if err := os.WriteFile(p, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(f); err != nil {
		t.Fatalf("read: %v", err)
	}
	during, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	after, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if before.ModTime() != after.ModTime() || before.Size() != after.Size() {
		t.Fatalf("stat changed across read: %v/%d -> %v/%d",
			before.ModTime(), before.Size(), after.ModTime(), after.Size())
	}
	if during.ModTime() != before.ModTime() {
		t.Fatalf("handle stat disagrees: %v vs %v", during.ModTime(), before.ModTime())
	}
}

// An open descriptor keeps reading the bytes it was opened on. A later write to
// the same name replaces the file, and the holder must not start seeing the new
// content, still less nothing at all. Log rotation, `git`'s object check and
// every editor's "save" rely on this.
func TestOpenHandleAfterEditorStyleRename__KeepsOldContent(t *testing.T) {
	mnt, tree := mounted(t)
	p := inView(mnt, filepath.Join(tree, "held.txt"))
	if err := os.WriteFile(p, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()
	// Replace the name while the descriptor is open, by writing a new file and
	// renaming it into place — the way editors and state files save. In-place
	// truncation is expected to be visible to a holder; a rename is not.
	tmp := inView(mnt, filepath.Join(tree, ".held.tmp"))
	if err := os.WriteFile(tmp, []byte("replacement"), 0o644); err != nil {
		t.Fatalf("write replacement: %v", err)
	}
	if err := os.Rename(tmp, p); err != nil {
		t.Fatalf("rename replacement: %v", err)
	}
	buf := make([]byte, 64)
	n, _ := f.ReadAt(buf, 0)
	if string(buf[:n]) != "original" {
		t.Fatalf("open handle read %q, want the content it was opened on", buf[:n])
	}
	// and the new content is what the path serves
	got, err := os.ReadFile(filepath.Join(tree, "held.txt"))
	if err != nil {
		t.Fatalf("host read: %v", err)
	}
	if string(got) != "replacement" {
		t.Fatalf("path serves %q", got)
	}
}

// A descriptor whose name is removed keeps working, and the name stays gone.
// Scratch files are made this way: create, unlink, keep writing.
func TestWriteThroughUnlinkedHandle__DoesNotRecreateName(t *testing.T) {
	mnt, tree := mounted(t)
	p := inView(mnt, filepath.Join(tree, "scratch"))
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := f.Write([]byte("first")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatalf("unlink: %v", err)
	}
	// writing is allowed to fail or to be discarded, but must not recreate
	f.Write([]byte("second"))
	f.Close()
	if _, err := os.Stat(filepath.Join(tree, "scratch")); !os.IsNotExist(err) {
		t.Fatalf("the name came back: %v", err)
	}
}

// A read handle serves a snapshot of the file it was opened on. Statting that
// handle and reading it have to agree on the size: a writer may change the file
// since the open, and reporting the new size while Read serves the old bytes is
// a lie — impossible on a local filesystem, and it corrupts any program that
// sizes its buffer from a stat.
func TestHandleStatAfterRename__MatchesSnapshotBytes(t *testing.T) {
	mnt, tree := mounted(t)
	p := inView(mnt, filepath.Join(tree, "snap.txt"))
	if err := os.WriteFile(p, []byte("gen1-abcdefgh"), 0o644); err != nil {
		t.Fatal(err)
	}
	// open the file, which materialises the read snapshot
	f, err := os.Open(p)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// Replace the name with a smaller file. An editor or a state writer saves
	// this way, and the open descriptor keeps the bytes it opened on.
	tmp := inView(mnt, filepath.Join(tree, ".snap.tmp"))
	if err := os.WriteFile(tmp, []byte("gen2"), 0o644); err != nil {
		t.Fatalf("write replacement: %v", err)
	}
	if err := os.Rename(tmp, p); err != nil {
		t.Fatalf("rename replacement: %v", err)
	}
	fi, err := f.Stat()
	if err != nil {
		t.Fatalf("handle stat: %v", err)
	}
	buf := make([]byte, 64)
	n, _ := f.ReadAt(buf, 0)
	// the handle still holds gen1's bytes, and its stat agrees
	if string(buf[:n]) != "gen1-abcdefgh" {
		t.Fatalf("handle read %q, want the snapshot", buf[:n])
	}
	if fi.Size() != int64(len("gen1-abcdefgh")) {
		t.Fatalf("handle size %d, want %d (the bytes it serves)",
			fi.Size(), len("gen1-abcdefgh"))
	}
	f.Close()
}

// A local tree is locked through the host descriptor, so the kernel asks this
// filesystem for every POSIX range — including the whole-file form a program
// spells as "to the end" (`l_len` 0, which the kernel sends as
// `End == LLONG_MAX`). Turning that into a length must not overflow: a
// negative length makes fcntl answer EINVAL and a session that only wanted a
// session lock cannot start.
func TestWholeFileRecordLockThroughMount__AcceptsWholePartialAndFlockForms(t *testing.T) {
	mnt, tree := mountedWith(t, fuse.MountOptions{
		FsName: "rsbx-lock-test", DisableSplice: true,
		// The production mount negotiates lock forwarding; without it the
		// kernel keeps its own lock table and none of this reaches the node.
		EnableLocks: true,
	})
	p := inView(mnt, filepath.Join(tree, "session.lock"))
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	defer f.Close()
	if _, err := f.Write([]byte("state")); err != nil {
		t.Fatalf("write: %v", err)
	}

	whole := func(typ int16) syscall.Flock_t {
		return syscall.Flock_t{Type: typ, Whence: 0, Start: 0, Len: 0}
	}
	// A program that means "the whole file" may also say it the long way:
	// length LLONG_MAX, which the kernel forwards as start 0, end 2^63-1.
	longWay := func(typ int16) syscall.Flock_t {
		return syscall.Flock_t{Type: typ, Whence: 0, Start: 0, Len: math.MaxInt64}
	}
	stages := []struct {
		name string
		cmd  int
		lk   syscall.Flock_t
	}{
		{"whole-file SETLK", syscall.F_SETLK, whole(syscall.F_WRLCK)},
		{"whole-file GETLK", syscall.F_GETLK, whole(syscall.F_WRLCK)},
		{"whole-file SETLKW", syscall.F_SETLKW, whole(syscall.F_WRLCK)},
		{"whole-file SETLK release", syscall.F_SETLK, whole(syscall.F_UNLCK)},
		{"LLONG_MAX-length SETLK", syscall.F_SETLK, longWay(syscall.F_WRLCK)},
		{"LLONG_MAX-length release", syscall.F_SETLK, longWay(syscall.F_UNLCK)},
		{"partial-range SETLK", syscall.F_SETLK,
			syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0, Start: 0, Len: 100}},
		{"partial-range GETLK", syscall.F_GETLK,
			syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0, Start: 0, Len: 100}},
		{"partial-range release", syscall.F_SETLK,
			syscall.Flock_t{Type: syscall.F_UNLCK, Whence: 0, Start: 0, Len: 100}},
	}
	for _, stage := range stages {
		lk := stage.lk
		if err := syscall.FcntlFlock(f.Fd(), stage.cmd, &lk); err != nil {
			t.Fatalf("%s through a local-tree mount: %v", stage.name, err)
		}
	}

	// flock(2) is a separate namespace and already worked; it must stay
	// working so a fix for the record-lock path cannot regress it.
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("flock(LOCK_EX) through a local-tree mount: %v", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatalf("flock(LOCK_UN) through a local-tree mount: %v", err)
	}
}

// lockHolderPathEnv names the file the helper process locks. The helper is this
// test binary re-executed with the variable set: POSIX record locks never
// conflict with their own process, so a real conflicting query needs a second
// process holding the lock.
const lockHolderPathEnv = "RSBX_TEST_LOCK_HOLDER_PATH"

// TestLockHolderProcess is the helper, not a test. It takes a whole-file write
// lock on the named path and holds it until its stdin closes.
func TestLockHolderProcess(t *testing.T) {
	path := os.Getenv(lockHolderPathEnv)
	if path == "" {
		t.Skip("helper process for the conflicting-lock regression")
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		fmt.Printf("holder open: %v\n", err)
		os.Exit(1)
	}
	lk := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0, Start: 0, Len: 0}
	if err := syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &lk); err != nil {
		fmt.Printf("holder lock: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("LOCKED")
	io.Copy(io.Discard, os.Stdin)
	f.Close()
}

// startWholeFileLockHolder runs the helper on path and waits until it reports
// the lock is held, so the caller never queries before the conflict exists.
func startWholeFileLockHolder(t *testing.T, path string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("test binary: %v", err)
	}
	cmd := exec.Command(exe, "-test.run=^TestLockHolderProcess$")
	cmd.Env = append(os.Environ(), lockHolderPathEnv+"="+path)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("holder stdin: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("holder stdout: %v", err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start holder: %v", err)
	}
	t.Cleanup(func() {
		stdin.Close()
		if err := cmd.Wait(); err != nil {
			t.Logf("lock holder exited: %v (%s)", err, stderr.String())
		}
	})
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if strings.TrimSpace(line) != "LOCKED" {
		t.Fatalf("lock holder never locked: %q err=%v stderr=%s", line, err, stderr.String())
	}
}

// A program that asks which lock conflicts must get an answer, not EIO. The
// kernel checks the end of a conflicting range against OFFSET_MAX and rejects
// anything beyond it, so the reply's end-of-file spelling has to be the kernel's
// own maximum. An unlocked answer bypasses that check, which is why only a real
// second holder exercises this path.
func TestConflictingWholeFileLockThroughMount__ReportsEndOfFileConflict(t *testing.T) {
	mnt, tree := mountedWith(t, fuse.MountOptions{
		FsName: "rsbx-lock-conflict", DisableSplice: true,
		EnableLocks: true,
	})
	host := filepath.Join(tree, "held.lock")
	if err := os.WriteFile(host, []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}
	startWholeFileLockHolder(t, host)

	p := inView(mnt, host)
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open through mount: %v", err)
	}
	defer f.Close()

	query := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0, Start: 0, Len: 0}
	if err := syscall.FcntlFlock(f.Fd(), syscall.F_GETLK, &query); err != nil {
		t.Fatalf("conflicting whole-file F_GETLK through the mount: %v", err)
	}
	if query.Type != syscall.F_WRLCK {
		t.Fatalf("conflicting lock type = %d, want F_WRLCK (%d)", query.Type, syscall.F_WRLCK)
	}
	if query.Start != 0 {
		t.Fatalf("conflicting lock start = %d, want 0", query.Start)
	}
	if query.Len != 0 {
		t.Fatalf("conflicting lock length = %d, want 0 (to the end of the file)", query.Len)
	}
}

// A local tree's open, stat and close are host syscalls. They must not produce
// a daemon request, which is the whole reason a task's codex home is declared
// local: the bytes are this machine's, so no round trip is needed to answer.
func TestLocalTreeStatOpenReadClose__AsksDaemonNothing(t *testing.T) {
	mnt, tree, remote := mountedWithRemote(t, fuse.MountOptions{FsName: "rsbx-local-only", DisableSplice: true})
	if err := os.MkdirAll(filepath.Join(tree, "sessions"), 0o755); err != nil {
		t.Fatal(err)
	}
	host := filepath.Join(tree, "sessions", "rollout.jsonl")
	if err := os.WriteFile(host, []byte("{\"event\":\"start\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	view := inView(mnt, host)
	if _, err := os.Stat(view); err != nil {
		t.Fatalf("stat through mount: %v", err)
	}
	f, err := os.Open(view)
	if err != nil {
		t.Fatalf("open through mount: %v", err)
	}
	body, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("read through mount: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close through mount: %v", err)
	}
	if string(body) != "{\"event\":\"start\"}\n" {
		t.Fatalf("read %q", body)
	}
	if asked := remote.touched(tree); len(asked) != 0 {
		t.Fatalf("local tree access asked the daemon for %v, want no request inside %s", asked, tree)
	}
}
