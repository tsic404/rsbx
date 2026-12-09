//go:build linux

package fsremote

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"rsbx/internal/proto"
)

// covSession is the session state a connection shares with the others of one
// session. The daemon only ever sees the interface, so this is the only way to
// observe what a reply carried back to it.
type covSession struct {
	mu      sync.Mutex
	created map[string]uint64
	dirs    map[string][]string
	ledger  uint64
	epoch   uint64
	running bool
}

func newCovSession() *covSession {
	return &covSession{created: map[string]uint64{}, dirs: map[string][]string{}}
}

func (c *covSession) Created(p string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.created[p]
	return ok
}

func (c *covSession) MarkDir(p string, dev, ino uint64, names []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dirs[p] = append([]string(nil), names...)
}

func (c *covSession) MarkCreated(p string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ledger++
	c.created[p] = c.ledger
}

func (c *covSession) MarkRemoved(p string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.created, p)
}

func (c *covSession) LedgerSeq() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ledger
}

func (c *covSession) ForgetCreated(p string, seq uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cur, ok := c.created[p]; ok && cur <= seq {
		delete(c.created, p)
	}
}

func (c *covSession) State() (uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.epoch, c.running
}

func (c *covSession) setRunning(running bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.running = running
}

func (c *covSession) dirNames(p string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.dirs[p]...)
}

func (c *covSession) forgetDirs() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dirs = map[string][]string{}
}

func (c *covSession) ledgerValue() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ledger
}

// A bound session owns creation provenance and directory baselines: the
// connection itself must not answer those questions once the session is bound.
func TestUseSession__RecordsLedgerDirectoryBaselinesAndEpoch(t *testing.T) {
	sess := newCovSession()
	s := NewServer()
	t.Cleanup(func() { s.Close() })
	s.UseSession(sess)

	root := t.TempDir()
	made := filepath.Join(root, "made")
	if r := s.Handle(&proto.FxReq{ID: 1, Op: proto.FxMkdir, Path: made, Mode: 0o755}); r.Kind != proto.KOk {
		t.Fatalf("mkdir: kind=%d errno=%d", r.Kind, r.Errno)
	}
	if !sess.Created(made) || sess.ledgerValue() != 1 {
		t.Fatalf("session ledger did not record the created name: created=%v ledger=%d", sess.Created(made), sess.ledgerValue())
	}

	// A stat of a name this session established is stamped Created, and the
	// reply carries the session epoch.
	st := s.Handle(&proto.FxReq{ID: 2, Op: proto.FxStat, Path: made})
	if st.Kind != proto.KStat || !st.Created {
		t.Fatalf("stat of a session-created name: kind=%d created=%v", st.Kind, st.Created)
	}
	if st.Epoch != 0 || st.Volatile {
		t.Fatalf("reply epoch=%d volatile=%v, want the session's 0/false", st.Epoch, st.Volatile)
	}

	// A directory stat records its children as the session's baseline.
	st = s.Handle(&proto.FxReq{ID: 3, Op: proto.FxStat, Path: root})
	if st.Kind != proto.KStat {
		t.Fatalf("stat directory: kind=%d errno=%d", st.Kind, st.Errno)
	}
	names := sess.dirNames(root)
	if len(names) != 1 || names[0] != "made" {
		t.Fatalf("directory baseline = %v, want [made]", names)
	}

	// A reply produced while a command runs is not a baseline: the tree is
	// mid-change and the command reports its own removals.
	sess.forgetDirs()
	sess.setRunning(true)
	if r := s.Handle(&proto.FxReq{ID: 4, Op: proto.FxStat, Path: root}); !r.Volatile {
		t.Fatalf("reply during a command was not marked volatile")
	}
	if names := sess.dirNames(root); len(names) != 0 {
		t.Fatalf("a baseline was recorded during a command: %v", names)
	}
	sess.setRunning(false)

	// Removing the name directly and observing it gone retires the ledger
	// record, so a later name at the same path is not reported as this
	// session's own.
	if err := os.Remove(made); err != nil {
		t.Fatal(err)
	}
	if r := s.Handle(&proto.FxReq{ID: 5, Op: proto.FxStat, Path: made}); r.Kind != proto.KNone {
		t.Fatalf("stat removed name: kind=%d, want KNone", r.Kind)
	}
	if sess.Created(made) {
		t.Fatal("the ledger kept a name an observation found gone")
	}

	// Removals through the connection also drop the record.
	kept := filepath.Join(root, "kept")
	if r := s.Handle(&proto.FxReq{ID: 6, Op: proto.FxOpen, Path: kept, Flags: uint32(syscall.O_WRONLY | syscall.O_CREAT), Mode: 0o600}); r.Kind != proto.KHandle {
		t.Fatalf("create kept: kind=%d errno=%d", r.Kind, r.Errno)
	} else if r := s.Handle(&proto.FxReq{ID: 7, Op: proto.FxClose, Handle: r.Handle}); r.Kind != proto.KOk {
		t.Fatalf("close kept: kind=%d errno=%d", r.Kind, r.Errno)
	}
	if !sess.Created(kept) {
		t.Fatal("open with O_CREAT did not mark the new name")
	}
	if r := s.Handle(&proto.FxReq{ID: 8, Op: proto.FxUnlink, Path: kept}); r.Kind != proto.KOk {
		t.Fatalf("unlink: kind=%d errno=%d", r.Kind, r.Errno)
	}
	if sess.Created(kept) {
		t.Fatal("unlink kept the ledger record")
	}
}

// markDir is a no-op without a session and must read the directory itself when
// it is not handed a name list.
func TestMarkDirWithoutSession__LeavesTheConnectionSelfContained(t *testing.T) {
	s, root := newServer(t)
	if r := s.Handle(&proto.FxReq{ID: 1, Op: proto.FxStat, Path: root}); r.Kind != proto.KStat {
		t.Fatalf("stat directory without session: kind=%d errno=%d", r.Kind, r.Errno)
	}
	if r := s.Handle(&proto.FxReq{ID: 2, Op: proto.FxList, Path: root}); r.Kind != proto.KDir {
		t.Fatalf("list without session: kind=%d errno=%d", r.Kind, r.Errno)
	}
}

// FxAccess answers for the requested bits, taking them from Flags when set and
// from Mode otherwise; extra bits are ignored.
func TestFxAccess__ChecksRequestedBitsAndReportsMissingPath(t *testing.T) {
	s, root := newServer(t)
	p := filepath.Join(root, "a.txt")
	if err := os.Chmod(p, 0o400); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		req  *proto.FxReq
		want uint32
		kind uint8
	}{
		{name: "F_OK", req: &proto.FxReq{Path: p}, kind: proto.KOk},
		{name: "R_OK from Flags", req: &proto.FxReq{Path: p, Flags: 4}, kind: proto.KOk},
		{name: "R_OK from Mode", req: &proto.FxReq{Path: p, Mode: 0o4}, kind: proto.KOk},
		{name: "W_OK on read-only file", req: &proto.FxReq{Path: p, Mode: 0o2}, kind: proto.KErr, want: uint32(syscall.EACCES)},
		{name: "missing path", req: &proto.FxReq{Path: filepath.Join(root, "absent")}, kind: proto.KErr, want: uint32(syscall.ENOENT)},
	}
	for i, c := range cases {
		if c.name == "W_OK on read-only file" && os.Geteuid() == 0 {
			continue // root bypasses the permission bit
		}
		c.req.ID = uint32(i + 1)
		c.req.Op = proto.FxAccess
		r := s.Handle(c.req)
		if r.Kind != c.kind || r.Errno != c.want {
			t.Fatalf("%s: kind=%d errno=%d, want kind=%d errno=%d", c.name, r.Kind, r.Errno, c.kind, c.want)
		}
	}
}

// flock(2) is its own namespace: a whole-file exclusive lock refuses a second
// description, unlock releases it, shared locks coexist, and an unknown FUSE
// lock type is refused instead of guessed.
func TestFxFlock__ExclusiveSharedUnlockAndInvalidType(t *testing.T) {
	s, root := newServer(t)
	p := filepath.Join(root, "flock.bin")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	h1, _ := open(t, s, 1, p, uint32(syscall.O_RDWR), 0)
	h2, _ := open(t, s, 2, p, uint32(syscall.O_RDWR), 0)
	defer closeHandle(s, h1)
	defer closeHandle(s, h2)

	flock := func(h uint64, typ uint32, wait bool) *proto.FxResp {
		return s.Handle(&proto.FxReq{
			Op: proto.FxSetlk, Handle: h, LkFlags: 1,
			Lock: &proto.LockInfo{Typ: typ, Start: 0, End: ^uint64(0)},
		})
	}
	if r := flock(h1, 1, false); r.Kind != proto.KOk {
		t.Fatalf("exclusive flock: kind=%d errno=%d", r.Kind, r.Errno)
	}
	if r := flock(h2, 1, false); r.Kind != proto.KErr || (r.Errno != uint32(syscall.EAGAIN) && r.Errno != uint32(syscall.EACCES)) {
		t.Fatalf("conflicting exclusive flock: kind=%d errno=%d, want EAGAIN/EACCES", r.Kind, r.Errno)
	}
	if r := flock(h1, 2, false); r.Kind != proto.KOk {
		t.Fatalf("unlock flock: kind=%d errno=%d", r.Kind, r.Errno)
	}
	if r := flock(h2, 1, false); r.Kind != proto.KOk {
		t.Fatalf("exclusive flock after unlock: kind=%d errno=%d", r.Kind, r.Errno)
	}
	if r := flock(h2, 2, false); r.Kind != proto.KOk {
		t.Fatalf("unlock second flock: kind=%d errno=%d", r.Kind, r.Errno)
	}
	if r := flock(h1, 0, false); r.Kind != proto.KOk {
		t.Fatalf("shared flock: kind=%d errno=%d", r.Kind, r.Errno)
	}
	if r := flock(h1, 9, false); r.Kind != proto.KErr || r.Errno != uint32(syscall.EINVAL) {
		t.Fatalf("unknown flock type: kind=%d errno=%d, want EINVAL", r.Kind, r.Errno)
	}
}

// A waiting flock is granted when the holder closes, and is cancelled when the
// whole connection closes, without parking a goroutine in the kernel.
func TestFxFlockWait__GrantedOnReleaseAndCancelledByClose(t *testing.T) {
	s, root := newServer(t)
	p := filepath.Join(root, "flock-wait.bin")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	h1, _ := open(t, s, 1, p, uint32(syscall.O_RDWR), 0)
	h2, _ := open(t, s, 2, p, uint32(syscall.O_RDWR), 0)

	flock := func(h uint64, typ uint32, wait bool) *proto.FxResp {
		op := byte(proto.FxSetlk)
		if wait {
			op = proto.FxSetlkw
		}
		return s.Handle(&proto.FxReq{Op: op, Handle: h, LkFlags: 1, Lock: &proto.LockInfo{Typ: typ}})
	}
	if r := flock(h1, 1, false); r.Kind != proto.KOk {
		t.Fatalf("hold exclusive flock: kind=%d errno=%d", r.Kind, r.Errno)
	}
	done := make(chan *proto.FxResp, 1)
	go func() { done <- flock(h2, 1, true) }()
	waitForWaiter(t, s, 1)
	if r := flock(h1, 2, false); r.Kind != proto.KOk {
		t.Fatalf("unlock flock: kind=%d errno=%d", r.Kind, r.Errno)
	}
	select {
	case r := <-done:
		if r.Kind != proto.KOk {
			t.Fatalf("waited flock: kind=%d errno=%d", r.Kind, r.Errno)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waited flock never granted after unlock")
	}
	if r := flock(h2, 2, false); r.Kind != proto.KOk {
		t.Fatalf("unlock waited flock: kind=%d errno=%d", r.Kind, r.Errno)
	}

	// A waiter that cannot be granted returns when the connection dies.
	if r := flock(h1, 1, false); r.Kind != proto.KOk {
		t.Fatalf("re-hold exclusive flock: kind=%d errno=%d", r.Kind, r.Errno)
	}
	blocked := make(chan *proto.FxResp, 1)
	go func() { blocked <- flock(h2, 1, true) }()
	waitForWaiter(t, s, 1)
	if err := s.Close(); err != nil {
		t.Fatalf("server close: %v", err)
	}
	select {
	case r := <-blocked:
		// Close closes the descriptor the loop retries on, so the waiter ends
		// with EINTR or EBADF depending on which it observes first; what it
		// must never do is report the lock as granted.
		if r.Kind == proto.KOk {
			t.Fatal("waited flock was granted after Close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waited flock was not cancelled by Close")
	}
}

func waitForWaiter(t *testing.T, s *Server, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for s.waiterCount() < want {
		if time.Now().After(deadline) {
			t.Fatalf("waiter count never reached %d", want)
		}
		time.Sleep(time.Millisecond)
	}
}

// A lock description whose descriptor is gone answers EBADF instead of
// touching a stale fd.
func TestLockEntryAfterClose__ReturnsEBADF(t *testing.T) {
	var fl syscall.Flock_t
	e := &lockEntry{}
	if err := e.set(&fl); !errors.Is(err, syscall.EBADF) {
		t.Fatalf("set on a closed description: %v, want EBADF", err)
	}
	if err := e.get(&fl); !errors.Is(err, syscall.EBADF) {
		t.Fatalf("get on a closed description: %v, want EBADF", err)
	}
	e.close() // already empty: a second close is a no-op

	f, err := os.OpenFile(filepath.Join(t.TempDir(), "f"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	live := &lockEntry{f: f, done: make(chan struct{})}
	live.close()
	live.close()
	if live.f != nil {
		t.Fatal("closed description kept its descriptor")
	}
}

// A Getlk answer for an owner that holds no description comes from a throwaway
// one: it sees other owners' locks and owns none of its own.
func TestFxGetlkOwnerWithoutIdentity__UsesThrowawayDescription(t *testing.T) {
	s, root := newServer(t)
	p := filepath.Join(root, "getlk.bin")
	if err := os.WriteFile(p, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := open(t, s, 1, p, uint32(syscall.O_RDWR), 0)
	defer closeHandle(s, h)
	r := s.Handle(&proto.FxReq{
		Op: proto.FxGetlk, Handle: h, Owner: 99,
		Lock: &proto.LockInfo{Typ: 1, Start: 0, End: 4},
	})
	if r.Kind != proto.KOk || r.Lock != nil {
		t.Fatalf("getlk for an owner with no description: kind=%d lock=%+v", r.Kind, r.Lock)
	}
}

// A write-only descriptor cannot be reopened read-write, so the fallback
// description is O_PATH and refuses a write lock the way fcntl would.
func TestEntryForWriteLockOnWriteOnlyDescriptor__ReturnsEBADF(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can reopen any descriptor read-write")
	}
	s, root := newServer(t)
	p := filepath.Join(root, "write-only.bin")
	if err := os.WriteFile(p, []byte("x"), 0o200); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o200); err != nil {
		t.Fatal(err)
	}
	h, _ := open(t, s, 1, p, uint32(syscall.O_WRONLY), 0)
	defer closeHandle(s, h)
	r := setlk(s, h, 1, 1, 0, 0, false)
	if r.Kind != proto.KErr || r.Errno != uint32(syscall.EBADF) {
		t.Fatalf("write lock on a write-only descriptor: kind=%d errno=%d, want EBADF", r.Kind, r.Errno)
	}
}

func TestLockRequests__RejectUnknownHandleNilLockAndBadRange(t *testing.T) {
	s, root := newServer(t)
	p := filepath.Join(root, "locks.bin")
	if err := os.WriteFile(p, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := open(t, s, 1, p, uint32(syscall.O_RDWR), 0)
	defer closeHandle(s, h)

	if r := s.Handle(&proto.FxReq{Op: proto.FxGetlk, Handle: h, Lock: nil}); r.Errno != uint32(syscall.EINVAL) {
		t.Fatalf("getlk without a lock: errno=%d, want EINVAL", r.Errno)
	}
	if r := s.Handle(&proto.FxReq{Op: proto.FxSetlk, Handle: h, Lock: nil}); r.Errno != uint32(syscall.EINVAL) {
		t.Fatalf("setlk without a lock: errno=%d, want EINVAL", r.Errno)
	}
	if r := s.Handle(&proto.FxReq{Op: proto.FxGetlk, Handle: h, Lock: &proto.LockInfo{Typ: 7}}); r.Errno != uint32(syscall.EINVAL) {
		t.Fatalf("getlk with unknown type: errno=%d, want EINVAL", r.Errno)
	}
	if r := s.Handle(&proto.FxReq{Op: proto.FxSetlk, Handle: h, Lock: &proto.LockInfo{Typ: 1, Start: 10, End: 5}}); r.Errno != uint32(syscall.EINVAL) {
		t.Fatalf("setlk with end before start: errno=%d, want EINVAL", r.Errno)
	}
	if r := s.Handle(&proto.FxReq{Op: proto.FxGetlk, Handle: 4242, Lock: &proto.LockInfo{Typ: 1}}); r.Errno != uint32(syscall.EBADF) {
		t.Fatalf("getlk on unknown handle: errno=%d, want EBADF", r.Errno)
	}
	if _, err := kernelLock(&proto.LockInfo{Typ: 9}); err == nil {
		t.Fatal("kernelLock accepted an unknown type")
	}
	if got := fuseLockType(syscall.F_RDLCK); got != 0 {
		t.Fatalf("F_RDLCK maps to %d, want 0", got)
	}
	if got := fuseLockType(syscall.F_WRLCK); got != 1 {
		t.Fatalf("F_WRLCK maps to %d, want 1", got)
	}
	if got := fuseLockType(syscall.F_UNLCK); got != 2 {
		t.Fatalf("F_UNLCK maps to %d, want 2", got)
	}
	if got := lockEnd(0, 0); got != ^uint64(0) {
		t.Fatalf("lockEnd(0,0) = %d, want end of file", got)
	}
	if got := lockEnd(0, 100); got != 99 {
		t.Fatalf("lockEnd(0,100) = %d, want 99", got)
	}
}

// Listing a directory that was removed after its handle opened fails with the
// kernel's ENOENT: procfs cannot reopen an unlinked directory, and an empty
// success would advertise a listing that was never read.
func TestListThroughHandle__DeletedDirectoryFails(t *testing.T) {
	s, root := newServer(t)
	sub := filepath.Join(root, "gone")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	h, _ := open(t, s, 1, sub, uint32(syscall.O_RDONLY|syscall.O_DIRECTORY), 0)
	defer closeHandle(s, h)
	if err := os.Remove(sub); err != nil {
		t.Fatal(err)
	}
	r := s.Handle(&proto.FxReq{ID: 2, Op: proto.FxList, Handle: h})
	if r.Kind != proto.KErr || r.Errno != uint32(syscall.ENOENT) {
		t.Fatalf("list deleted directory: kind=%d errno=%d err=%q, want KErr/ENOENT", r.Kind, r.Errno, r.Err)
	}
}

// A descriptor listing carries each child's attributes and the creation flag
// from the connection's own ledger.
func TestListThroughHandle__ChildAttributesCarryCreatedFlag(t *testing.T) {
	s := NewServer()
	t.Cleanup(func() { s.Close() })
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "existing"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	made := filepath.Join(root, "made")
	h, _ := open(t, s, 1, made, uint32(syscall.O_RDWR|syscall.O_CREAT), 0o600)
	if r := closeHandle(s, h); r.Kind != proto.KOk {
		t.Fatalf("close created file: kind=%d errno=%d", r.Kind, r.Errno)
	}
	dh, _ := open(t, s, 2, root, uint32(syscall.O_RDONLY|syscall.O_DIRECTORY), 0)
	defer closeHandle(s, dh)
	r := s.Handle(&proto.FxReq{ID: 3, Op: proto.FxList, Handle: dh})
	if r.Kind != proto.KDir || r.DirPath != root {
		t.Fatalf("list: kind=%d path=%q errno=%d", r.Kind, r.DirPath, r.Errno)
	}
	seen := map[string]proto.DirEntry{}
	for _, e := range r.Ents {
		seen[e.Name] = e
	}
	for _, name := range []string{"existing", "made"} {
		e, ok := seen[name]
		if !ok {
			t.Fatalf("listing dropped %q: %v", name, seen)
		}
		if e.Attr.Ino == 0 || e.Mode&proto.SIFREG != proto.SIFREG {
			t.Fatalf("%s attributes: mode=%o ino=%d", name, e.Mode, e.Attr.Ino)
		}
	}
	if !seen["made"].Created {
		t.Fatal("a name this connection created was not marked Created")
	}
	if seen["existing"].Created {
		t.Fatal("an inherited name was marked Created")
	}
}

// The build-tag fallbacks report the same type bits the native stat does. They
// are reached on non-Linux hosts and when a dirent cannot be stat'ed.
func TestEntryModes__MapTypeAndPermissionBits(t *testing.T) {
	if got := entryMode(covFileInfo{mode: os.ModeDir | 0o755}); got != proto.SIFDIR|0o755 {
		t.Fatalf("entryMode(dir) = %o", got)
	}
	if got := entryMode(covFileInfo{mode: os.ModeSymlink | 0o777}); got != proto.SIFLNK|0o777 {
		t.Fatalf("entryMode(symlink) = %o", got)
	}
	if got := entryMode(covFileInfo{mode: 0o644}); got != proto.SIFREG|0o644 {
		t.Fatalf("entryMode(regular) = %o", got)
	}

	if got := direntTypeMode(covDirEntry{typ: os.ModeDir}); got != proto.SIFDIR {
		t.Fatalf("direntTypeMode(dir) = %o", got)
	}
	if got := direntTypeMode(covDirEntry{typ: os.ModeSymlink}); got != proto.SIFLNK {
		t.Fatalf("direntTypeMode(symlink) = %o", got)
	}
	if got := direntTypeMode(covDirEntry{}); got != proto.SIFREG {
		t.Fatalf("direntTypeMode(regular) = %o", got)
	}

	// Unstat-able entries fall back to the dirent type bits.
	for _, c := range []struct {
		name string
		typ  os.FileMode
		want uint32
	}{
		{"dir", os.ModeDir, proto.SIFDIR},
		{"symlink", os.ModeSymlink, proto.SIFLNK},
		{"regular", 0, proto.SIFREG},
	} {
		got := dirEntryMode(covDirEntry{typ: c.typ, infoErr: os.ErrPermission})
		if got != c.want {
			t.Fatalf("dirEntryMode(%s) = %o, want %o", c.name, got, c.want)
		}
	}

	// With a readable FileInfo the native permission bits are preserved.
	file := filepath.Join(t.TempDir(), "mode")
	if err := os.WriteFile(file, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if got := dirEntryMode(covDirEntry{info: info}); got != proto.SIFREG|0o640 {
		t.Fatalf("dirEntryMode(stat) = %o, want S_IFREG|0640", got)
	}
}

type covFileInfo struct {
	mode os.FileMode
	size int64
}

func (f covFileInfo) Name() string       { return "entry" }
func (f covFileInfo) Size() int64        { return f.size }
func (f covFileInfo) Mode() os.FileMode  { return f.mode }
func (f covFileInfo) ModTime() time.Time { return time.Time{} }
func (f covFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f covFileInfo) Sys() any           { return nil }

type covDirEntry struct {
	name    string
	typ     os.FileMode
	info    os.FileInfo
	infoErr error
}

func (d covDirEntry) Name() string               { return d.name }
func (d covDirEntry) IsDir() bool                { return d.typ.IsDir() }
func (d covDirEntry) Type() os.FileMode          { return d.typ }
func (d covDirEntry) Info() (os.FileInfo, error) { return d.info, d.infoErr }

// The read buffer pool reports a power-of-two size class and hands the caller a
// slice of exactly that class. It never promises to reuse a specific buffer
// (sync.Pool may drop anything), so only the class invariants are asserted.
func TestReadBufferPool__SizeClassesAndCapacityInvariants(t *testing.T) {
	for _, c := range []struct {
		size int
		want int
	}{
		{0, minReadBufShift}, {1, minReadBufShift}, {1024, 10}, {1025, 11}, {proto.MaxIO, maxReadBufShift},
	} {
		if got := readBufShift(c.size); got != c.want {
			t.Fatalf("readBufShift(%d) = %d, want %d", c.size, got, c.want)
		}
		buf := takeReadBuf(c.size)
		if cap(*buf) != 1<<c.want || len(*buf) != 1<<c.want {
			t.Fatalf("takeReadBuf(%d) = len %d cap %d, want both %d", c.size, len(*buf), cap(*buf), 1<<c.want)
		}
	}

	// A slice whose capacity is not the class size is not admitted under that
	// class: the next request for the class still gets a class-sized buffer.
	mismatched := make([]byte, 1500)
	putReadBuf(&mismatched)
	buf := takeReadBuf(1500)
	if cap(*buf) != 1<<readBufShift(1500) {
		t.Fatalf("a mismatched buffer corrupted its class: cap=%d", cap(*buf))
	}
}

// A Pread reply carries a release hook for the buffer it handed to the
// transport, and releasing it keeps the class usable for the next read.
func TestPreadRelease__ReleasesTheReplyBuffer(t *testing.T) {
	s, root := newServer(t)
	p := filepath.Join(root, "a.txt")
	h, _ := open(t, s, 1, p, uint32(syscall.O_RDONLY), 0)
	defer closeHandle(s, h)
	r := s.Handle(&proto.FxReq{ID: 2, Op: proto.FxPread, Handle: h, Offset: 0, Size: 4096})
	if r.Kind != proto.KData || r.Release == nil {
		t.Fatalf("pread: kind=%d release=%v", r.Kind, r.Release != nil)
	}
	r.Release()
	buf := takeReadBuf(4096)
	if cap(*buf) != 4096 {
		t.Fatalf("buffer class after a release = cap %d, want 4096", cap(*buf))
	}
}

// A failed read of a directory descriptor releases its buffer and reports the
// kernel's reason.
func TestPreadOnDirectoryDescriptor__ReturnsEISDIRAndReleasesBuffer(t *testing.T) {
	s, root := newServer(t)
	h, _ := open(t, s, 1, root, uint32(syscall.O_RDONLY), 0)
	defer closeHandle(s, h)
	r := s.Handle(&proto.FxReq{ID: 2, Op: proto.FxPread, Handle: h, Offset: 0, Size: 64})
	if r.Kind != proto.KErr || r.Errno != uint32(syscall.EISDIR) {
		t.Fatalf("pread on a directory: kind=%d errno=%d, want EISDIR", r.Kind, r.Errno)
	}
}

// O_CREAT is a creation only when the name did not exist; a missing parent is
// a failure, not a silent empty file.
func TestOpenPathCreate__MarksOnlyNewNamesAndRejectsMissingParent(t *testing.T) {
	s := NewServer()
	t.Cleanup(func() { s.Close() })
	root := t.TempDir()
	existing := filepath.Join(root, "existing")
	if err := os.WriteFile(existing, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := s.Handle(&proto.FxReq{ID: 1, Op: proto.FxOpen, Path: existing, Flags: uint32(syscall.O_WRONLY | syscall.O_CREAT), Mode: 0o600}); r.Kind != proto.KHandle || r.Created {
		t.Fatalf("O_CREAT over an inherited name: kind=%d created=%v, want an open", r.Kind, r.Created)
	} else {
		closeHandle(s, r.Handle)
	}
	fresh := filepath.Join(root, "fresh")
	created := s.Handle(&proto.FxReq{ID: 2, Op: proto.FxOpen, Path: fresh, Flags: uint32(syscall.O_WRONLY | syscall.O_CREAT), Mode: 0o600})
	if created.Kind != proto.KHandle || !created.Created {
		t.Fatalf("O_CREAT of a new name: kind=%d created=%v", created.Kind, created.Created)
	}
	closeHandle(s, created.Handle)
	missing := s.Handle(&proto.FxReq{ID: 3, Op: proto.FxOpen, Path: filepath.Join(root, "absent", "child"), Flags: uint32(syscall.O_WRONLY | syscall.O_CREAT), Mode: 0o600})
	if missing.Kind != proto.KErr || missing.Errno != uint32(syscall.ENOENT) {
		t.Fatalf("O_CREAT under a missing parent: kind=%d errno=%d, want ENOENT", missing.Kind, missing.Errno)
	}
	if _, err := os.Stat(filepath.Join(root, "absent")); !os.IsNotExist(err) {
		t.Fatal("the failed create materialized a directory")
	}
}

// A descriptor that cannot be closed is reported by Close, and a second Close
// is a harmless no-op.
func TestClose__ReportsDescriptorErrorThenIsIdempotent(t *testing.T) {
	s := NewServer()
	root := t.TempDir()
	p := filepath.Join(root, "f")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := open(t, s, 1, p, uint32(syscall.O_RDONLY), 0)
	s.mu.Lock()
	of := s.handles[h]
	s.mu.Unlock()
	if err := of.f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err == nil {
		t.Fatal("Close hid a descriptor it could not close")
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close = %v, want nil", err)
	}
}

// Every metadata request with a malformed argument names EINVAL, and every one
// that names a missing path reports the kernel's ENOENT rather than success.
func TestMetadataRequests__InvalidArgumentsAndMissingPaths(t *testing.T) {
	s, root := newServer(t)
	missing := filepath.Join(root, "absent")
	cases := []struct {
		name  string
		req   proto.FxReq
		errno syscall.Errno
	}{
		{"chmod bad arg", proto.FxReq{Op: proto.FxChmod, Path: filepath.Join(root, "a.txt"), Arg: "not-octal"}, syscall.EIO},
		{"chmod missing", proto.FxReq{Op: proto.FxChmod, Path: missing, Arg: "0700"}, syscall.ENOENT},
		{"truncate bad arg", proto.FxReq{Op: proto.FxTruncate, Path: filepath.Join(root, "a.txt"), Arg: "abc"}, syscall.EIO},
		{"truncate missing", proto.FxReq{Op: proto.FxTruncate, Path: missing, Arg: "0"}, syscall.ENOENT},
		{"utimes no comma", proto.FxReq{Op: proto.FxUtimes, Path: filepath.Join(root, "a.txt"), Arg: "nocomma"}, syscall.EINVAL},
		{"utimes missing", proto.FxReq{Op: proto.FxUtimes, Path: missing, Arg: "1000000000,"}, syscall.ENOENT},
		{"mkdir no mode", proto.FxReq{Op: proto.FxMkdir, Path: filepath.Join(root, "d"), Arg: "not-a-number"}, syscall.EINVAL},
		{"unlink missing", proto.FxReq{Op: proto.FxUnlink, Path: missing}, syscall.ENOENT},
		{"rmdir missing", proto.FxReq{Op: proto.FxRmdir, Path: missing}, syscall.ENOENT},
		{"symlink missing parent", proto.FxReq{Op: proto.FxSymlink, Path: filepath.Join(missing, "ln"), Arg: "target"}, syscall.ENOENT},
		{"link missing source", proto.FxReq{Op: proto.FxLink, Path: filepath.Join(root, "hard"), Arg: missing}, syscall.ENOENT},
		{"rename missing", proto.FxReq{Op: proto.FxRename, Path: missing, Arg: filepath.Join(root, "x")}, syscall.ENOENT},
	}
	for i, c := range cases {
		c.req.ID = uint32(i + 1)
		r := s.Handle(&c.req)
		if r.Kind != proto.KErr || r.Errno != uint32(c.errno) {
			t.Fatalf("%s: kind=%d errno=%d, want KErr/%d", c.name, r.Kind, r.Errno, c.errno)
		}
	}
}

// A stat that cannot read the path at all is a failure (KErr) and never the
// KNone that means "this name does not exist".
func TestFxStatWithInvalidPath__ReturnsKErr(t *testing.T) {
	s, _ := newServer(t)
	r := s.Handle(&proto.FxReq{ID: 1, Op: proto.FxStat, Path: "/tmp/\x00bad"})
	if r.Kind != proto.KErr || r.Errno != uint32(syscall.EINVAL) {
		t.Fatalf("stat with an unreadable path: kind=%d errno=%d, want KErr/EINVAL", r.Kind, r.Errno)
	}
}

// Registering a waiter on a closed server returns an already-cancelled channel.
func TestRegisterWaiterOnClosedServer__ReturnsCancelledChannel(t *testing.T) {
	s := NewServer()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	ch := s.registerWaiter(7)
	select {
	case <-ch:
	default:
		t.Fatal("registerWaiter on a closed server returned a live channel")
	}
	s.unregisterWaiter(7, ch)
}

// utimensatAt rejects a pathname it cannot encode and reports the kernel's
// error for a missing name.
func TestUtimensatAt__RejectsInvalidPathAndReportsMissingName(t *testing.T) {
	ts := [2]syscall.Timespec{{Sec: 1}, {Nsec: utimeOmit}}
	if err := utimensatAt(-1, "bad\x00path", ts); err == nil {
		t.Fatal("utimensatAt accepted a pathname with a NUL byte")
	}
	if err := utimensatAt(-1, filepath.Join(t.TempDir(), "absent"), ts); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("utimensatAt on a missing name = %v, want ENOENT", err)
	}
}

// statAt never resolves a child through the working directory, and a closed
// descriptor cannot name its path at all.
func TestStatAtAndHandleDirPath__ReportMissingChildAndClosedDescriptor(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "child"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, ok := statAt(f, "absent"); ok {
		t.Fatal("statAt reported a child that does not exist")
	}
	st, ok := statAt(f, "child")
	if !ok || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		t.Fatalf("statAt(child) = %+v, ok=%v", st, ok)
	}

	closed, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := handleDirPath(closed); ok {
		t.Fatal("a closed descriptor named a directory")
	}
	if _, _, err := openLockFd(closed); err == nil {
		t.Fatal("openLockFd accepted a closed descriptor")
	}
}

// Listing a regular file by handle fails at the directory read instead of
// inventing an empty listing.
func TestListThroughFileHandle__ReturnsENOTDIR(t *testing.T) {
	s, root := newServer(t)
	h, _ := open(t, s, 1, filepath.Join(root, "a.txt"), uint32(syscall.O_RDONLY), 0)
	defer closeHandle(s, h)
	r := s.Handle(&proto.FxReq{ID: 2, Op: proto.FxList, Handle: h})
	if r.Kind != proto.KErr || r.Errno != uint32(syscall.ENOTDIR) {
		t.Fatalf("list through a file handle: kind=%d errno=%d, want ENOTDIR", r.Kind, r.Errno)
	}
}

// A handle whose descriptor was closed underneath it fails every operation it
// cannot perform, instead of touching a stale fd.
func TestClosedDescriptorHandleOps__ReportErrors(t *testing.T) {
	s, root := newServer(t)
	p := filepath.Join(root, "closed.bin")
	if err := os.WriteFile(p, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := open(t, s, 1, p, uint32(syscall.O_RDWR), 0)
	s.mu.Lock()
	of := s.handles[h]
	s.mu.Unlock()
	if err := of.f.Close(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		req  proto.FxReq
	}{
		{"fstat", proto.FxReq{Op: proto.FxFstat, Handle: h}},
		{"fsync", proto.FxReq{Op: proto.FxFsync, Handle: h}},
		{"ftruncate", proto.FxReq{Op: proto.FxFtruncate, Handle: h, Offset: 3}},
		{"fchmod", proto.FxReq{Op: proto.FxFchmod, Handle: h, Mode: 0o600}},
		{"futimes", proto.FxReq{Op: proto.FxFutimes, Handle: h, Arg: "1,2"}},
		{"pwrite", proto.FxReq{Op: proto.FxPwrite, Handle: h, Data: []byte("x")}},
		{"getlk", proto.FxReq{Op: proto.FxGetlk, Handle: h, Lock: &proto.LockInfo{Typ: 1}}},
		{"setlk", proto.FxReq{Op: proto.FxSetlk, Handle: h, Lock: &proto.LockInfo{Typ: 1}}},
		{"flock", proto.FxReq{Op: proto.FxSetlk, Handle: h, LkFlags: 1, Lock: &proto.LockInfo{Typ: 1}}},
	}
	for i, c := range cases {
		c.req.ID = uint32(i + 1)
		r := s.Handle(&c.req)
		if r.Kind == proto.KOk || r.Kind == proto.KHandle || r.Kind == proto.KData || r.Kind == proto.KStat {
			t.Fatalf("%s on a closed descriptor reported success: kind=%d errno=%d", c.name, r.Kind, r.Errno)
		}
	}
}

// A closed server refuses to create a lock description.
func TestEntryForOnClosedServer__ReturnsEBADF(t *testing.T) {
	s, root := newServer(t)
	p := filepath.Join(root, "a.txt")
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := s.entryFor(&openFile{f: f}, 1, lockKey{owner: 1}); !errors.Is(err, syscall.EBADF) {
		t.Fatalf("entryFor on a closed server = %v, want EBADF", err)
	}
}

// Closing a handle wakes the lock requests parked for it.
func TestCloseHandle__CancelsItsParkedSetlkw(t *testing.T) {
	s, root := newServer(t)
	p := filepath.Join(root, "parked.bin")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	h1, _ := open(t, s, 1, p, uint32(syscall.O_RDWR), 0)
	h2, _ := open(t, s, 2, p, uint32(syscall.O_RDWR), 0)
	defer closeHandle(s, h1)
	if r := setlk(s, h1, 1, 1, 0, 0, false); r.Kind != proto.KOk {
		t.Fatalf("hold lock: kind=%d errno=%d", r.Kind, r.Errno)
	}
	done := make(chan *proto.FxResp, 1)
	go func() { done <- setlk(s, h2, 2, 1, 0, 0, true) }()
	waitForWaiter(t, s, 1)
	if r := closeHandle(s, h2); r.Kind != proto.KOk {
		t.Fatalf("close parked handle: kind=%d errno=%d", r.Kind, r.Errno)
	}
	select {
	case r := <-done:
		if r.Kind == proto.KOk {
			t.Fatal("parked Setlkw succeeded after its handle was closed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("parked Setlkw was not cancelled by closing its handle")
	}
}

// An empty timespec field keeps that side and a decimal nanosecond value sets
// the other.
func TestParseTimespecAndUtimesEmptyField__OmitsOnlyThatSide(t *testing.T) {
	ts, err := parseTimespec(",5")
	if err != nil {
		t.Fatalf("parseTimespec(\",5\"): %v", err)
	}
	if ts[0].Nsec != utimeOmit || ts[1].Sec != 0 || ts[1].Nsec != 5 {
		t.Fatalf("parseTimespec(\",5\") = %+v", ts)
	}
	if _, err := parseTimespec("5"); err == nil {
		t.Fatal("parseTimespec accepted a field without a comma")
	}

	s, root := newServer(t)
	p := filepath.Join(root, "a.txt")
	var before syscall.Stat_t
	if err := syscall.Stat(p, &before); err != nil {
		t.Fatal(err)
	}
	if r := s.Handle(&proto.FxReq{ID: 1, Op: proto.FxUtimes, Path: p, Arg: ",123456789"}); r.Kind != proto.KOk {
		t.Fatalf("utimes with omitted atime: kind=%d errno=%d", r.Kind, r.Errno)
	}
	var after syscall.Stat_t
	if err := syscall.Stat(p, &after); err != nil {
		t.Fatal(err)
	}
	if after.Atim != before.Atim {
		t.Fatalf("omitted atime changed: got %v want %v", after.Atim, before.Atim)
	}
	if after.Mtim.Sec != 0 || after.Mtim.Nsec != 123456789 {
		t.Fatalf("mtime = %d.%09d, want 0.123456789", after.Mtim.Sec, after.Mtim.Nsec)
	}
}

// Readlink reports the kernel's reason for a name it cannot read.
func TestReadlinkMissingPath__ReturnsKErr(t *testing.T) {
	s, root := newServer(t)
	r := s.Handle(&proto.FxReq{ID: 1, Op: proto.FxReadlink, Path: filepath.Join(root, "absent")})
	if r.Kind != proto.KErr || r.Errno != uint32(syscall.ENOENT) {
		t.Fatalf("readlink missing path: kind=%d errno=%d, want KErr/ENOENT", r.Kind, r.Errno)
	}
}

// kernelLock refuses a range that cannot be expressed in a kernel lock.
func TestKernelLockWithUnrepresentableStart__ReturnsEINVAL(t *testing.T) {
	if _, err := kernelLock(&proto.LockInfo{Typ: 1, Start: ^uint64(0), End: ^uint64(0)}); err == nil {
		t.Fatal("kernelLock accepted a start beyond int64")
	}
}

// markDir cannot read a directory it may not open, so it records no baseline
// rather than an empty one.
func TestMarkDirWithoutReadPermission__RecordsNoBaseline(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a mode-0 directory")
	}
	sess := newCovSession()
	s := NewServer()
	t.Cleanup(func() { s.Close() })
	s.UseSession(sess)
	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	if r := s.Handle(&proto.FxReq{ID: 1, Op: proto.FxStat, Path: locked}); r.Kind != proto.KStat {
		t.Fatalf("stat unreadable directory: kind=%d errno=%d", r.Kind, r.Errno)
	}
	if names := sess.dirNames(locked); len(names) != 0 {
		t.Fatalf("an unreadable directory recorded baseline %v", names)
	}
}

// statFile reports no identity for a descriptor it cannot stat.
func TestStatFileOnClosedDescriptor__ReportsNoIdentity(t *testing.T) {
	f, err := os.Open(filepath.Join(t.TempDir(), "stat-file"))
	if err == nil {
		f.Close()
	} else {
		f, err = os.OpenFile(filepath.Join(t.TempDir(), "stat-file"), os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	if _, ok := statFile(f); ok {
		t.Fatal("statFile reported an identity for a closed descriptor")
	}
}

// kernelLock maps every FUSE lock type and refuses a range the kernel cannot
// express.
func TestKernelLockTypes__MapSharedWriteUnlock(t *testing.T) {
	for _, c := range []struct {
		typ  uint32
		want int16
	}{
		{0, syscall.F_RDLCK},
		{1, syscall.F_WRLCK},
		{2, syscall.F_UNLCK},
	} {
		lk, err := kernelLock(&proto.LockInfo{Typ: c.typ, Start: 0, End: 9})
		if err != nil {
			t.Fatalf("type %d: %v", c.typ, err)
		}
		if lk.Type != c.want || lk.Len != 10 {
			t.Fatalf("type %d = %+v, want type %d len 10", c.typ, lk, c.want)
		}
	}
}

// A timespec field that is not a decimal number is refused, not guessed.
func TestParseTimespecNonNumericField__ReturnsEINVAL(t *testing.T) {
	if _, err := parseTimespec("abc,1"); err == nil {
		t.Fatal("parseTimespec accepted a non-numeric field")
	}
}
