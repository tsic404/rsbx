//go:build linux

package fusefs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"github.com/hanwen/go-fuse/v2/fuse"
	"golang.org/x/sys/unix"

	"rsbx/internal/proto"
)

// statfsRemote answers capacity queries with test-controlled values while
// delegating every other filesystem operation to the real daemon test tree.
type statfsRemote struct {
	*mappedRemote
	mu      sync.Mutex
	stats   proto.Statfs
	err     error
	errno   syscall.Errno
	raw     *proto.FxResp
	nilResp bool
	queries int
}

func (r *statfsRemote) Do(req *proto.FxReq) (*proto.FxResp, error) {
	if req.Op != proto.FxStatfs {
		return r.mappedRemote.Do(req)
	}
	r.mu.Lock()
	r.queries++
	stats, err, errno, raw, nilResp := r.stats, r.err, r.errno, r.raw, r.nilResp
	r.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if nilResp {
		return nil, nil
	}
	if raw != nil {
		return raw, nil
	}
	if errno != 0 {
		return &proto.FxResp{ID: req.ID, Kind: proto.KErr, Errno: uint32(errno), Err: errno.Error()}, nil
	}
	return &proto.FxResp{ID: req.ID, Kind: proto.KStatfs, Statfs: stats}, nil
}

func (r *statfsRemote) set(stats proto.Statfs) {
	r.mu.Lock()
	r.stats, r.err, r.errno, r.raw, r.nilResp = stats, nil, 0, nil, false
	r.mu.Unlock()
}

func (r *statfsRemote) fail(err error) {
	r.mu.Lock()
	r.err, r.errno, r.raw, r.nilResp = err, 0, nil, false
	r.mu.Unlock()
}

func (r *statfsRemote) failErrno(errno syscall.Errno) {
	r.mu.Lock()
	r.err, r.errno, r.raw, r.nilResp = nil, errno, nil, false
	r.mu.Unlock()
}

func (r *statfsRemote) setRaw(resp *proto.FxResp) {
	r.mu.Lock()
	r.stats, r.err, r.errno, r.raw, r.nilResp = proto.Statfs{}, nil, 0, resp, false
	r.mu.Unlock()
}

func (r *statfsRemote) setNil() {
	r.mu.Lock()
	r.stats, r.err, r.errno, r.raw, r.nilResp = proto.Statfs{}, nil, 0, nil, true
	r.mu.Unlock()
}

func (r *statfsRemote) queryCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.queries
}

func hostStatfs(t *testing.T, p string) proto.Statfs {
	t.Helper()
	var st unix.Statfs_t
	if err := unix.Statfs(p, &st); err != nil {
		t.Fatal(err)
	}
	return proto.Statfs{
		Bsize:   uint32(st.Bsize),
		Frsize:  uint32(st.Frsize),
		Blocks:  st.Blocks,
		Bfree:   st.Bfree,
		Bavail:  st.Bavail,
		Files:   st.Files,
		Ffree:   st.Ffree,
		Namelen: uint32(st.Namelen),
	}
}

func assertStatfsOut(t *testing.T, out *fuse.StatfsOut, want proto.Statfs, path string) {
	t.Helper()
	got := proto.Statfs{
		Bsize:   out.Bsize,
		Frsize:  out.Frsize,
		Blocks:  out.Blocks,
		Bfree:   out.Bfree,
		Bavail:  out.Bavail,
		Files:   out.Files,
		Ffree:   out.Ffree,
		Namelen: out.NameLen,
	}
	if got != want {
		t.Fatalf("statfs %s = %+v, want %+v", path, got, want)
	}
}

func TestStatfs__LocalPathReportsLocalFilesystem(t *testing.T) {
	localDir := filepath.Join(t.TempDir(), "local")
	mustHostDir(t, localDir)
	localFile := filepath.Join(localDir, "file.txt")
	mustHostFile(t, localFile, "local", 0o644)

	lay := excludeLayout(t, []string{localDir}, nil, nil)
	root, mapped := sourceRoot(t, lay)
	fake := &statfsRemote{mappedRemote: mapped, stats: proto.Statfs{
		Bsize: 111, Frsize: 222, Blocks: 1 << 60, Bfree: 1, Bavail: 1, Files: 1, Ffree: 1, Namelen: 7,
	}}
	root.lay.Remote = fake

	for _, p := range []string{localDir, localFile} {
		node, _ := lookupNode(t, root, p)
		if node.src.kind != sourceHost {
			t.Fatalf("%s backing kind = %v, want sourceHost", p, node.src.kind)
		}
		var out fuse.StatfsOut
		if errno := node.Statfs(context.Background(), &out); errno != 0 {
			t.Fatalf("statfs %s: %v", p, errno)
		}
		assertStatfsOut(t, &out, hostStatfs(t, p), p)
	}
	if got := fake.queryCount(); got != 0 {
		t.Fatalf("local capacity queries sent %d daemon requests, want 0", got)
	}
}

func TestStatfs__RemoteAndRootPathsReportDaemonCapacity(t *testing.T) {
	daemonStats := proto.Statfs{
		Bsize: 4096, Frsize: 65536,
		Blocks: 1<<40 + 3, Bfree: 1<<39 + 5, Bavail: 1<<38 + 7,
		Files: 1<<30 + 11, Ffree: 1<<29 + 13, Namelen: 143,
	}
	root, mapped := sourceRoot(t, &Layout{})
	remoteDir(t, mapped, "/remote/dir")
	fake := &statfsRemote{mappedRemote: mapped, stats: daemonStats}
	root.lay.Remote = fake

	var rootOut fuse.StatfsOut
	if errno := root.Statfs(context.Background(), &rootOut); errno != 0 {
		t.Fatalf("statfs /: %v", errno)
	}
	assertStatfsOut(t, &rootOut, daemonStats, "/")
	if got := fake.queryCount(); got != 1 {
		t.Fatalf("mount root capacity queries = %d, want 1", got)
	}

	node, _ := lookupNode(t, root, "/remote/dir")
	if node.src.kind != sourceRemote {
		t.Fatalf("remote dir backing kind = %v, want sourceRemote", node.src.kind)
	}
	var out fuse.StatfsOut
	if errno := node.Statfs(context.Background(), &out); errno != 0 {
		t.Fatalf("statfs /remote/dir: %v", errno)
	}
	assertStatfsOut(t, &out, daemonStats, "/remote/dir")
	if got := fake.queryCount(); got != 2 {
		t.Fatalf("remote capacity queries = %d, want 2", got)
	}
	if out.Bsize == out.Frsize {
		t.Fatalf("test source must distinguish f_bsize from f_frsize: %d", out.Bsize)
	}
	if got, want := uint64(out.Bavail)*uint64(out.Frsize), daemonStats.Bavail*uint64(daemonStats.Frsize); got != want {
		t.Fatalf("available bytes via f_frsize = %d, want %d", got, want)
	}
	if got, want := out.Blocks*uint64(out.Frsize), daemonStats.Blocks*uint64(daemonStats.Frsize); got != want {
		t.Fatalf("total bytes via f_frsize = %d, want %d", got, want)
	}
}

func TestStatfs__MixedAndRemoteExceptionDirectoriesUseDaemonCapacity(t *testing.T) {
	base := t.TempDir()
	localRoot := filepath.Join(base, "local")
	both := filepath.Join(localRoot, "both")
	empty := filepath.Join(localRoot, "empty")
	plain := filepath.Join(localRoot, "plain")
	excludedBoth := filepath.Join(both, "remote")
	excludedEmpty := filepath.Join(empty, "remote")

	mustHostDir(t, both)
	mustHostFile(t, filepath.Join(both, "local.txt"), "local", 0o644)
	mustHostDir(t, excludedBoth)
	mustHostFile(t, filepath.Join(excludedBoth, "host-same-name"), "host", 0o644)
	mustHostDir(t, empty)
	mustHostFile(t, filepath.Join(empty, "local.txt"), "local", 0o644)
	mustHostDir(t, plain)
	mustHostFile(t, filepath.Join(plain, "local.txt"), "local", 0o644)

	lay := excludeLayout(t, []string{localRoot}, nil, []string{excludedBoth, excludedEmpty})
	root, mapped := sourceRoot(t, lay)
	remoteDir(t, mapped, both)
	remoteDir(t, mapped, empty)
	remoteDir(t, mapped, excludedBoth)
	daemonFile(t, mapped, filepath.Join(excludedBoth, "daemon.txt"), []byte("daemon"), 0o644)

	daemonStats := proto.Statfs{Bsize: 4096, Frsize: 8192, Blocks: 9001, Bfree: 8002, Bavail: 7003, Files: 6004, Ffree: 5005, Namelen: 200}
	fake := &statfsRemote{mappedRemote: mapped, stats: daemonStats}
	root.lay.Remote = fake

	localChild, _ := lookupNode(t, root, filepath.Join(both, "local.txt"))
	requireBacking(t, localChild, filepath.Join(both, "local.txt"), sourceHost, false)
	remoteChild, _ := lookupNode(t, root, excludedBoth)
	requireBacking(t, remoteChild, excludedBoth, sourceRemote, false)

	for _, p := range []string{both, empty} {
		node, _ := lookupNode(t, root, p)
		requireBacking(t, node, p, sourceHost, false)
		var out fuse.StatfsOut
		if errno := node.Statfs(context.Background(), &out); errno != 0 {
			t.Fatalf("statfs %s: %v", p, errno)
		}
		assertStatfsOut(t, &out, daemonStats, p)
	}
	if got := fake.queryCount(); got != 2 {
		t.Fatalf("mixed directory capacity queries = %d, want 2", got)
	}

	exception, _ := lookupNode(t, root, excludedBoth)
	requireBacking(t, exception, excludedBoth, sourceRemote, false)
	var exceptionOut fuse.StatfsOut
	if errno := exception.Statfs(context.Background(), &exceptionOut); errno != 0 {
		t.Fatalf("statfs remote exception %s: %v", excludedBoth, errno)
	}
	assertStatfsOut(t, &exceptionOut, daemonStats, excludedBoth)
	if got := fake.queryCount(); got != 3 {
		t.Fatalf("remote exception capacity queries = %d, want 3", got)
	}

	plainNode, _ := lookupNode(t, root, plain)
	requireBacking(t, plainNode, plain, sourceHost, false)
	var plainOut fuse.StatfsOut
	if errno := plainNode.Statfs(context.Background(), &plainOut); errno != 0 {
		t.Fatalf("statfs %s: %v", plain, errno)
	}
	assertStatfsOut(t, &plainOut, hostStatfs(t, plain), plain)
	if got := fake.queryCount(); got != 3 {
		t.Fatalf("plain local directory sent a daemon capacity query: count=%d", got)
	}
}

func TestStatfs__ConsecutiveQueriesReflectDaemonCapacityWithoutCaching(t *testing.T) {
	root, mapped := sourceRoot(t, &Layout{})
	remoteDir(t, mapped, "/data")
	fake := &statfsRemote{mappedRemote: mapped}
	root.lay.Remote = fake
	node, _ := lookupNode(t, root, "/data")

	first := proto.Statfs{Bsize: 4096, Frsize: 4096, Blocks: 100, Bfree: 60, Bavail: 50, Files: 20, Ffree: 10, Namelen: 255}
	second := proto.Statfs{Bsize: 4096, Frsize: 4096, Blocks: 200, Bfree: 150, Bavail: 140, Files: 40, Ffree: 30, Namelen: 128}
	fake.set(first)
	var out fuse.StatfsOut
	if errno := node.Statfs(context.Background(), &out); errno != 0 {
		t.Fatalf("first statfs: %v", errno)
	}
	assertStatfsOut(t, &out, first, "first")

	fake.set(second)
	var next fuse.StatfsOut
	if errno := node.Statfs(context.Background(), &next); errno != 0 {
		t.Fatalf("second statfs: %v", errno)
	}
	assertStatfsOut(t, &next, second, "second")
	if got := fake.queryCount(); got != 2 {
		t.Fatalf("consecutive capacity queries = %d, want 2 without caching", got)
	}

	fake.set(proto.Statfs{})
	var zero fuse.StatfsOut
	if errno := node.Statfs(context.Background(), &zero); errno != 0 {
		t.Fatalf("genuine all-zero source capacity failed: %v", errno)
	}
	assertStatfsOut(t, &zero, proto.Statfs{}, "zero")
	if got := fake.queryCount(); got != 3 {
		t.Fatalf("zero-capacity query count = %d, want 3", got)
	}
}

func TestStatfs__ResolverPathReportsLocalFilesystem(t *testing.T) {
	_, hosts, resolv := resolverFixture(t)
	mustHostFile(t, hosts, "127.0.0.1 localhost\n", 0o600)
	lay := resolverLayout(t, nil, nil, []string{hosts, resolv})
	root, mapped := sourceRoot(t, lay)
	fake := &statfsRemote{mappedRemote: mapped, stats: proto.Statfs{
		Bsize: 111, Frsize: 222, Blocks: 1 << 60, Bfree: 1, Bavail: 1, Files: 1, Ffree: 1, Namelen: 7,
	}}
	root.lay.Remote = fake
	node, _ := lookupNode(t, root, hosts)
	requireBacking(t, node, hosts, sourceResolver, true)

	var out fuse.StatfsOut
	if errno := node.Statfs(context.Background(), &out); errno != 0 {
		t.Fatalf("statfs resolver path: %v", errno)
	}
	assertStatfsOut(t, &out, hostStatfs(t, hosts), hosts)
	if got := fake.queryCount(); got != 0 {
		t.Fatalf("resolver capacity queries = %d, want 0", got)
	}

	if err := os.Remove(hosts); err != nil {
		t.Fatal(err)
	}
	if errno := node.Statfs(context.Background(), &out); errno != syscall.ENOENT {
		t.Fatalf("statfs removed resolver path = %v, want ENOENT", errno)
	}
	if got := fake.queryCount(); got != 0 {
		t.Fatalf("missing resolver capacity queries = %d, want 0", got)
	}
}

func TestStatfs__OpenHandleKeepsSourceWhenPathBecomesLocal(t *testing.T) {
	dataPath := filepath.Join(t.TempDir(), "project", "data")
	root, mapped := sourceRoot(t, &Layout{})
	remoteDir(t, mapped, dataPath)
	daemonFile(t, mapped, filepath.Join(dataPath, "remote.txt"), []byte("remote"), 0o644)

	daemonStats := proto.Statfs{Bsize: 8192, Frsize: 16384, Blocks: 7777, Bfree: 6666, Bavail: 5555, Files: 4444, Ffree: 1111, Namelen: 100}
	fake := &statfsRemote{mappedRemote: mapped, stats: daemonStats}
	root.lay.Remote = fake
	node, _ := lookupNode(t, root, dataPath)
	if node.src.kind != sourceRemote {
		t.Fatalf("initial backing kind = %v, want sourceRemote", node.src.kind)
	}
	h, _, errno := node.OpendirHandle(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatalf("open remote dir handle: %v", errno)
	}
	defer h.(*handle).Release(context.Background())

	mustHostDir(t, dataPath)
	mustHostFile(t, filepath.Join(dataPath, "local.txt"), "local", 0o644)
	installed, err := root.state.installTree(dataPath, filepath.Dir(dataPath), "", false)
	if err != nil {
		t.Fatalf("install local tree at %s: %v", dataPath, err)
	}
	if !installed {
		t.Fatalf("install local tree at %s = not installed", dataPath)
	}
	if got := root.state.route(dataPath).kind; got != sourceHost {
		t.Fatalf("route after local install = %v, want sourceHost", got)
	}
	if localStats := hostStatfs(t, dataPath); localStats == daemonStats {
		t.Fatal("test fixture local and daemon capacity coincide; choose distinguishable values")
	}

	var out fuse.StatfsOut
	if errno := node.Statfs(context.Background(), &out); errno != 0 {
		t.Fatalf("statfs opened remote handle: %v", errno)
	}
	assertStatfsOut(t, &out, daemonStats, dataPath)
	if got := fake.queryCount(); got != 1 {
		t.Fatalf("opened handle capacity queries = %d, want 1", got)
	}
}

func TestStatfs__RemoteFailuresAreDistinctAndNeverFallBack(t *testing.T) {
	t.Run("missing_daemon_path_does_not_use_local_same_name", func(t *testing.T) {
		base := t.TempDir()
		localRoot := filepath.Join(base, "local")
		exceptionPath := filepath.Join(localRoot, "gone")
		mustHostDir(t, exceptionPath)
		mustHostFile(t, filepath.Join(exceptionPath, "local.txt"), "local", 0o644)

		lay := excludeLayout(t, []string{localRoot}, nil, []string{exceptionPath})
		root, mapped := sourceRoot(t, lay)
		remoteDir(t, mapped, exceptionPath)
		daemonFile(t, mapped, filepath.Join(exceptionPath, "remote.txt"), []byte("remote"), 0o644)
		node, _ := lookupNode(t, root, exceptionPath)
		requireBacking(t, node, exceptionPath, sourceRemote, false)
		if err := os.RemoveAll(mapped.host(exceptionPath)); err != nil {
			t.Fatal(err)
		}

		var out fuse.StatfsOut
		if errno := node.Statfs(context.Background(), &out); errno != syscall.ENOENT {
			t.Fatalf("missing daemon path errno = %v, want ENOENT", errno)
		}
	})

	t.Run("permission_and_disconnect_are_distinct", func(t *testing.T) {
		root, mapped := sourceRoot(t, &Layout{})
		remoteDir(t, mapped, "/denied")
		node, _ := lookupNode(t, root, "/denied")
		fake := &statfsRemote{mappedRemote: mapped}
		root.lay.Remote = fake

		fake.failErrno(syscall.EACCES)
		var out fuse.StatfsOut
		if errno := node.Statfs(context.Background(), &out); errno != syscall.EACCES {
			t.Fatalf("permission denied errno = %v, want EACCES", errno)
		}

		fake.fail(errors.New("rsbx: filesystem connection lost"))
		if errno := node.Statfs(context.Background(), &out); errno != syscall.EIO {
			t.Fatalf("disconnect errno = %v, want EIO", errno)
		}
		if got := fake.queryCount(); got != 2 {
			t.Fatalf("failure capacity queries = %d, want 2 without stale reuse", got)
		}
	})

	t.Run("local_query_failure_returns_local_error_without_daemon", func(t *testing.T) {
		localDir := filepath.Join(t.TempDir(), "local")
		localFile := filepath.Join(localDir, "gone.txt")
		mustHostFile(t, localFile, "local", 0o644)

		lay := excludeLayout(t, []string{localDir}, nil, nil)
		root, mapped := sourceRoot(t, lay)
		fake := &statfsRemote{mappedRemote: mapped, stats: proto.Statfs{Blocks: 777}}
		root.lay.Remote = fake
		node, _ := lookupNode(t, root, localFile)
		requireBacking(t, node, localFile, sourceHost, false)
		if err := os.Remove(localFile); err != nil {
			t.Fatal(err)
		}

		var out fuse.StatfsOut
		errno := node.Statfs(context.Background(), &out)
		if errno != syscall.ENOENT && errno != syscall.ESTALE {
			t.Fatalf("missing local path errno = %v, want ENOENT or ESTALE", errno)
		}
		if got := fake.queryCount(); got != 0 {
			t.Fatalf("local failure sent %d daemon requests, want 0", got)
		}
	})

	t.Run("malformed_and_missing_replies_are_errors_not_zero", func(t *testing.T) {
		root, mapped := sourceRoot(t, &Layout{})
		remoteDir(t, mapped, "/weird")
		node, _ := lookupNode(t, root, "/weird")
		fake := &statfsRemote{mappedRemote: mapped}
		root.lay.Remote = fake

		fake.setRaw(&proto.FxResp{Kind: proto.KOk})
		var out fuse.StatfsOut
		if errno := node.Statfs(context.Background(), &out); errno != syscall.EIO {
			t.Fatalf("wrong reply kind errno = %v, want EIO", errno)
		}
		fake.setNil()
		if errno := node.Statfs(context.Background(), &out); errno != syscall.EIO {
			t.Fatalf("nil reply errno = %v, want EIO", errno)
		}
		if got := fake.queryCount(); got != 2 {
			t.Fatalf("malformed reply queries = %d, want 2", got)
		}
	})

	t.Run("missing_remote_is_error_not_zero", func(t *testing.T) {
		root, _ := sourceRoot(t, &Layout{})
		root.lay.Remote = nil
		var out fuse.StatfsOut
		if errno := root.Statfs(context.Background(), &out); errno != syscall.EIO {
			t.Fatalf("missing remote errno = %v, want EIO", errno)
		}
	})

	t.Run("synthetic_facility_fails_explicitly", func(t *testing.T) {
		root, _ := sourceRoot(t, &Layout{Synthetic: []string{"/proc"}})
		node, _ := lookupNode(t, root, "/proc")
		if node.src.kind != sourceSynthetic {
			t.Fatalf("synthetic backing kind = %v, want sourceSynthetic", node.src.kind)
		}
		var out fuse.StatfsOut
		if errno := node.Statfs(context.Background(), &out); errno != syscall.ENOSYS {
			t.Fatalf("synthetic statfs errno = %v, want ENOSYS", errno)
		}
	})
}
