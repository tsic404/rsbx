package daemon

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A connection without a session token is served by the zero session: every
// method must be safe to call on it, because the daemon calls them
// unconditionally whether or not the request named a session.
func TestNilSession__AnswersAsNoSession(t *testing.T) {
	var table sessionTable
	if s := table.acquire(""); s != nil {
		t.Fatalf("an empty token acquired session %v, want none", s)
	}
	table.release("", nil)

	var s *session
	if s.Created("/name") {
		t.Fatal("a nil session reported a name as created")
	}
	if s.LedgerSeq() != 0 {
		t.Fatal("a nil session reported a ledger generation")
	}
	if epoch, volatile := s.State(); epoch != 0 || volatile {
		t.Fatalf("nil session state = (%d, %v), want (0, false)", epoch, volatile)
	}
	if s.currentEpoch() != 0 {
		t.Fatal("a nil session reported a current epoch")
	}
	s.MarkCreated("/name")
	s.MarkRemoved("/name")
	s.ForgetCreated("/name", 0)
	s.MarkDir("/dir", 1, 2, []string{"child"})
	s.commandStarted()
	s.commandFinished()
	s.unsubscribe(nil)
	s.unsubscribe(&sessionSub{write: func(uint64, []string) bool { return true }})
}

// A subscriber whose write fails is forgotten, so a dead view cannot keep
// slowing the session's announcements.
func TestCommandFinishedWriteFailure__DropsSubscriber(t *testing.T) {
	var table sessionTable
	s := table.acquire("token")
	defer table.release("token", s)

	dir := t.TempDir()
	child := filepath.Join(dir, "child")
	if err := os.WriteFile(child, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(dir, &st); err != nil {
		t.Fatal(err)
	}
	s.MarkDir(dir, uint64(st.Dev), st.Ino, []string{"child"})
	s.commandStarted()
	dead := s.subscribe(func(uint64, []string) bool { return false })
	if err := os.Remove(child); err != nil {
		t.Fatal(err)
	}
	s.commandFinished()

	s.mu.Lock()
	_, still := s.subs[dead]
	s.mu.Unlock()
	if still {
		t.Fatal("a subscriber whose announcement failed was kept")
	}
}

// Commands can nest. Only the last one finishing ends the non-retainable
// window and reconciles the tree; an inner finish must not announce changes the
// outer command is still making.
func TestCommandFinishedWhileAnotherRuns__ReconcilesOnlyOnce(t *testing.T) {
	var table sessionTable
	s := table.acquire("token")
	defer table.release("token", s)

	dir := t.TempDir()
	child := filepath.Join(dir, "child")
	if err := os.WriteFile(child, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(dir, &st); err != nil {
		t.Fatal(err)
	}
	s.MarkDir(dir, uint64(st.Dev), st.Ino, []string{"child"})

	var changed [][]string
	sub := s.subscribe(func(_ uint64, names []string) bool {
		if len(names) > 0 {
			changed = append(changed, append([]string(nil), names...))
		}
		return true
	})
	defer s.unsubscribe(sub)

	s.commandStarted()
	s.commandStarted()
	if err := os.Remove(child); err != nil {
		t.Fatal(err)
	}
	s.commandFinished()
	if _, running := s.State(); !running {
		t.Fatal("the outer command was reported finished too early")
	}
	if len(changed) != 0 {
		t.Fatalf("an inner finish announced %v", changed)
	}

	s.commandFinished()
	if _, running := s.State(); running {
		t.Fatal("the session stayed volatile after both commands finished")
	}
	if len(changed) != 1 || changed[0][0] != child {
		t.Fatalf("announcements = %v, want the removed %s", changed, child)
	}
}

// A directory whose inode was replaced is gone for the view, even though the
// path still names something.
func TestReconcileDirsReplacedDirectory__ReportsPathGone(t *testing.T) {
	var table sessionTable
	s := table.acquire("token")
	defer table.release("token", s)

	dir := t.TempDir()
	s.MarkDir(dir, 1, 1, nil) // a snapshot of an inode that is not there

	var changed []string
	sub := s.subscribe(func(_ uint64, names []string) bool {
		changed = append(changed, names...)
		return true
	})
	defer s.unsubscribe(sub)

	s.commandStarted()
	s.commandFinished()
	if len(changed) != 1 || changed[0] != dir {
		t.Fatalf("announcements = %v, want the replaced %s", changed, dir)
	}
	s.mu.Lock()
	_, kept := s.dirs[dir]
	s.mu.Unlock()
	if kept {
		t.Fatal("a snapshot of a replaced inode was kept")
	}
}

// A directory the comparison cannot read is announced — what the view retained
// may be stale — but its snapshot is kept so a later comparison still starts
// from what the view saw.
func TestReconcileDirsUnreadable__AnnouncesAndKeepsSnapshot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions, so EACCES cannot be produced")
	}
	var table sessionTable
	s := table.acquire("token")
	defer table.release("token", s)

	dir := t.TempDir()
	var st syscall.Stat_t
	if err := syscall.Lstat(dir, &st); err != nil {
		t.Fatal(err)
	}
	s.MarkDir(dir, uint64(st.Dev), st.Ino, nil)

	var changed []string
	sub := s.subscribe(func(_ uint64, names []string) bool {
		changed = append(changed, names...)
		return true
	})
	defer s.unsubscribe(sub)

	// Execute-only keeps lstat working while readdir is refused.
	if err := os.Chmod(dir, 0o111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	s.commandStarted()
	s.commandFinished()

	if len(changed) != 1 || changed[0] != dir {
		t.Fatalf("announcements = %v, want the unreadable %s", changed, dir)
	}
	s.mu.Lock()
	_, kept := s.dirs[dir]
	s.mu.Unlock()
	if !kept {
		t.Fatal("the snapshot of an unreadable directory was dropped")
	}
}

// A directory that still lstat's but can no longer be listed because its target
// vanished is confirmed gone, not merely unreadable.
func TestReconcileDirsVanishedListing__ReportsPathGone(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(link, &st); err != nil {
		t.Fatal(err)
	}

	var table sessionTable
	s := table.acquire("token")
	defer table.release("token", s)
	s.MarkDir(link, uint64(st.Dev), st.Ino, nil)

	var changed []string
	sub := s.subscribe(func(_ uint64, names []string) bool {
		changed = append(changed, names...)
		return true
	})
	defer s.unsubscribe(sub)

	// Removing the target keeps the symlink's lstat valid while readdir fails
	// with ENOENT, which is absence rather than a lookup that could not run.
	if err := os.RemoveAll(target); err != nil {
		t.Fatal(err)
	}
	s.commandStarted()
	s.commandFinished()
	if len(changed) != 1 || changed[0] != link {
		t.Fatalf("announcements = %v, want the vanished %s", changed, link)
	}
	s.mu.Lock()
	_, kept := s.dirs[link]
	s.mu.Unlock()
	if kept {
		t.Fatal("a snapshot of a directory confirmed gone was kept")
	}
}
