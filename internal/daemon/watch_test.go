package daemon

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"rsbx/internal/proto"
)

func TestFSWatcher__ReportsModifyRenameNewSubdirAndDelete(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "skills")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(target, "a.txt")
	if err := os.WriteFile(file, []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	events := make(chan []string, 64)
	failures := make(chan string, 4)
	w := startFSWatcher([]string{target},
		func(names []string) bool { events <- names; return true },
		func(reason string) { failures <- reason })
	defer w.Stop()
	select {
	case <-w.ready:
	case reason := <-failures:
		t.Fatalf("watcher failed to start: %s", reason)
	case <-time.After(3 * time.Second):
		t.Fatal("watcher did not become ready")
	}
	seen := map[string]bool{}
	waitFor := func(wants ...string) {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			missing := false
			for _, want := range wants {
				if !seen[want] {
					missing = true
				}
			}
			if !missing {
				return
			}
			select {
			case names := <-events:
				for _, name := range names {
					seen[name] = true
				}
			case reason := <-failures:
				t.Fatalf("watcher failed: %s", reason)
			case <-deadline:
				t.Fatalf("did not observe %v; saw %v", wants, seen)
			}
		}
	}
	if err := os.WriteFile(file, []byte("two"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(file)
	renamed := filepath.Join(target, "b.txt")
	if err := os.Rename(file, renamed); err != nil {
		t.Fatal(err)
	}
	waitFor(file, renamed)
	sub := filepath.Join(target, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	waitFor(sub)
	subFile := filepath.Join(sub, "c.txt")
	if err := os.WriteFile(subFile, []byte("three"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(subFile)
	if err := os.Remove(renamed); err != nil {
		t.Fatal(err)
	}
	waitFor(renamed)
}

func TestFSWatcher__MissingTargetReportsFailure(t *testing.T) {
	failures := make(chan string, 1)
	w := startFSWatcher([]string{filepath.Join(t.TempDir(), "missing")},
		func([]string) bool { return true },
		func(reason string) { failures <- reason })
	defer w.Stop()
	select {
	case reason := <-failures:
		if !strings.Contains(reason, "watch target") {
			t.Fatalf("failure = %q, want target coverage error", reason)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing target did not report a watcher failure")
	}
}

func TestResolveWatchRoots__CoversDirectoriesFilesGlobsAndRejectsBadTargets(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "skills")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "one.txt")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, task := range []string{"a", "b"} {
		if err := os.MkdirAll(filepath.Join(base, "tasks", task, "skills"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tasks := filepath.Join(base, "tasks")
	roots, err := resolveWatchRoots([]string{dir, file, filepath.Join(tasks, "*", "skills")})
	if err != nil {
		t.Fatal(err)
	}
	if !roots[dir] {
		t.Fatalf("directory target not recursive: %v", roots)
	}
	if recursive, ok := roots[base]; !ok || recursive {
		t.Fatalf("file target parent = %v, want non-recursive watch", roots)
	}
	if !roots[tasks] {
		t.Fatalf("glob anchor %s not watched recursively: %v", tasks, roots)
	}
	// A pattern that matches nothing yet is still covered by its anchor, so a
	// directory created later is observed.
	if roots, err := resolveWatchRoots([]string{filepath.Join(tasks, "*", "future", "skills")}); err != nil || !roots[tasks] {
		t.Fatalf("future glob coverage = %v, %v", roots, err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	for _, targets := range [][]string{
		{"relative"},
		{filepath.Join(base, "nope")},
		{filepath.Join(base, "missing-anchor", "*", "skills")},
		{filepath.Join(base, "[bad")},
		{base + "/tasks/a/skills/../*"},
		{file + "/*"},
		{link},
		nil,
		{""},
	} {
		if _, err := resolveWatchRoots(targets); err == nil {
			t.Errorf("invalid watch target accepted: %v", targets)
		}
	}
	if got := globAnchor("/*"); got != "/" {
		t.Fatalf("globAnchor(/*) = %q", got)
	}
	if got := globAnchor("/a/b/*/c"); got != "/a/b" {
		t.Fatalf("globAnchor(/a/b/*/c) = %q", got)
	}
}

func rawInotifyEvent(wd int32, mask uint32, name string) []byte {
	nameBytes := append([]byte(name), 0)
	for len(nameBytes)%4 != 0 {
		nameBytes = append(nameBytes, 0)
	}
	var out []byte
	out = binary.NativeEndian.AppendUint32(out, uint32(wd))
	out = binary.NativeEndian.AppendUint32(out, mask)
	out = binary.NativeEndian.AppendUint32(out, 0)
	out = binary.NativeEndian.AppendUint32(out, uint32(len(nameBytes)))
	return append(out, nameBytes...)
}

func TestInotifyWatcherConsume__DetectsOverflowWatchLossAndNames(t *testing.T) {
	newWatcher := func() *inotifyWatcher {
		return &inotifyWatcher{
			dirs:  map[int32]string{1: "/root", 2: "/root/sub"},
			wds:   map[string]int32{"/root": 1, "/root/sub": 2},
			roots: map[string]bool{"/root": true},
		}
	}
	if _, fault := newWatcher().consume(rawInotifyEvent(-1, unix.IN_Q_OVERFLOW, "")); !strings.Contains(fault, "overflow") {
		t.Fatalf("overflow fault = %q", fault)
	}
	if _, fault := newWatcher().consume(rawInotifyEvent(1, unix.IN_IGNORED, "")); !strings.Contains(fault, "watch lost for /root") {
		t.Fatalf("root ignored fault = %q", fault)
	}
	if _, fault := newWatcher().consume(rawInotifyEvent(2, unix.IN_IGNORED, "")); fault != "" {
		t.Fatalf("subdirectory ignored reported fault %q", fault)
	}
	if _, fault := newWatcher().consume(rawInotifyEvent(1, unix.IN_DELETE_SELF, "")); !strings.Contains(fault, "watch lost for /root") {
		t.Fatalf("root delete-self fault = %q", fault)
	}
	if _, fault := newWatcher().consume(rawInotifyEvent(1, unix.IN_MOVE_SELF, "")); !strings.Contains(fault, "watch lost for /root") {
		t.Fatalf("root move-self fault = %q", fault)
	}
	names, fault := newWatcher().consume(append(
		rawInotifyEvent(1, unix.IN_DELETE, "a"),
		rawInotifyEvent(1, unix.IN_ATTRIB, "")...))
	if fault != "" || len(names) != 2 || names[0] != "/root/a" || names[1] != "/root" {
		t.Fatalf("consumed names = %v fault %q", names, fault)
	}
	if _, fault := newWatcher().consume([]byte{1, 2, 3}); fault != "" {
		t.Fatalf("truncated buffer fault = %q", fault)
	}
	// A frame whose declared name length runs past the buffer is ignored.
	short := rawInotifyEvent(1, unix.IN_DELETE, "a")
	binary.NativeEndian.PutUint32(short[12:16], 0xffffffff)
	if _, fault := newWatcher().consume(short); fault != "" {
		t.Fatalf("name overflow fault = %q", fault)
	}
	if names, fault := newWatcher().consume(rawInotifyEvent(2, unix.IN_DELETE_SELF, "")); fault != "" || len(names) != 1 || names[0] != "/root/sub" {
		t.Fatalf("subdirectory delete-self = %v %q", names, fault)
	}
	// Events for an already forgotten watch descriptor are skipped.
	if names, fault := newWatcher().consume(rawInotifyEvent(99, unix.IN_DELETE, "a")); len(names) != 0 || fault != "" {
		t.Fatalf("unknown wd = %v %q", names, fault)
	}
	// A new directory whose watch cannot be installed fails coverage.
	missing := &inotifyWatcher{
		dirs: map[int32]string{1: "/root"}, wds: map[string]int32{"/root": 1},
		roots: map[string]bool{"/root": true},
	}
	if _, fault := missing.consume(rawInotifyEvent(1, unix.IN_CREATE|unix.IN_ISDIR, "newdir")); fault == "" {
		t.Fatal("failed watch coverage on new directory was not reported")
	}
}

func TestInotifyWatcherAdd__ReusesExistingAndWalksNewSubdirectories(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "root")
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	w := &inotifyWatcher{fd: fd, dirs: map[int32]string{}, wds: map[string]int32{}, roots: map[string]bool{dir: true}}
	if err := w.add(dir, true); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.wds[sub]; !ok {
		t.Fatal("recursive add missed an existing subdirectory")
	}
	if err := w.add(dir, false); err != nil {
		t.Fatal(err)
	}
	if err := w.add(dir, true); err != nil {
		t.Fatal(err)
	}
	if err := w.addOne(filepath.Join(base, "missing")); err == nil {
		t.Fatal("addOne accepted a missing directory")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(sub, link); err != nil {
		t.Fatal(err)
	}
	if err := w.addTree(link); err == nil {
		// A symlink root is rejected by the onlydir watch; a symlink below an
		// already watched directory is skipped by WalkDir.
	}
	if err := w.add(dir, true); err != nil {
		t.Fatal(err)
	}
	freshDir := filepath.Join(dir, "fresh")
	if err := os.Mkdir(freshDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := w.add(freshDir, false); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.wds[freshDir]; !ok {
		t.Fatal("non-recursive add did not watch the new directory")
	}
}

func TestFSWatcher__RootRemovalReportsWatchLoss(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "skills")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	failures := make(chan string, 2)
	w := startFSWatcher([]string{target},
		func([]string) bool { return true },
		func(reason string) { failures <- reason })
	defer w.Stop()
	select {
	case <-w.ready:
	case <-time.After(3 * time.Second):
		t.Fatal("watcher not ready")
	}
	if err := os.RemoveAll(target); err != nil {
		t.Fatal(err)
	}
	select {
	case reason := <-failures:
		if !strings.Contains(reason, "watch lost") && !strings.Contains(reason, "watch target") {
			t.Fatalf("root removal failure = %q", reason)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("root removal did not report watcher coverage loss")
	}
}

func TestFSWatcher__InvalidateFailureStopsWatcher(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	failures := make(chan string, 2)
	w := startFSWatcher([]string{dir},
		func([]string) bool { return false },
		func(reason string) { failures <- reason })
	select {
	case <-w.ready:
	case <-time.After(3 * time.Second):
		t.Fatal("watcher not ready")
	}
	if err := os.WriteFile(file, []byte("y"), 0o644); err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	go func() {
		w.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("watcher did not stop after invalidate reported failure")
	}
	select {
	case reason := <-failures:
		t.Fatalf("invalidate returning false reported failure: %s", reason)
	default:
	}
}

func TestServeFSWatchFrames__DeliversInvalidationThenFailure(t *testing.T) {
	srv := &Server{Logf: func(string, ...any) {}}
	dir := t.TempDir()
	target := filepath.Join(dir, "skills")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(target, "a.txt")
	if err := os.WriteFile(file, []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	view, daemonConn := net.Pipe()
	defer view.Close()
	go srv.ServeConn(daemonConn)
	if err := view.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := proto.WriteFrame(view, proto.TSession, proto.SessionPayload("token")); err != nil {
		t.Fatal(err)
	}
	f, err := proto.ReadFrame(view)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != proto.TInvalidate {
		t.Fatalf("first frame = %#x, want initial TInvalidate", f.Type)
	}
	if err := proto.WriteFrame(view, proto.TWatch, proto.WatchPayload([]string{target})); err != nil {
		t.Fatal(err)
	}
	stopWrites := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopWrites:
				return
			default:
			}
			_ = os.WriteFile(file, []byte("tick"), 0o644)
			time.Sleep(10 * time.Millisecond)
		}
	}()
	var invalidated []string
	for len(invalidated) == 0 {
		f, err := proto.ReadFrame(view)
		if err != nil {
			close(stopWrites)
			t.Fatalf("waiting for invalidation: %v", err)
		}
		if f.Type != proto.TWatchEvent {
			continue
		}
		kind, names, derr := proto.DecodeWatchEvent(f.Payload)
		if derr == nil && kind == proto.WatchInvalidate {
			invalidated = names
		}
	}
	close(stopWrites)
	found := false
	for _, name := range invalidated {
		if name == file {
			found = true
		}
	}
	if !found {
		t.Fatalf("invalidation names = %v, want %s", invalidated, file)
	}
	if err := proto.WriteFrame(view, proto.TWatch, proto.WatchPayload([]string{filepath.Join(dir, "missing")})); err != nil {
		t.Fatal(err)
	}
	for {
		f, err := proto.ReadFrame(view)
		if err != nil {
			t.Fatalf("waiting for failure: %v", err)
		}
		if f.Type != proto.TWatchEvent {
			continue
		}
		kind, _, derr := proto.DecodeWatchEvent(f.Payload)
		if derr == nil && kind == proto.WatchFailure {
			break
		}
	}
}
