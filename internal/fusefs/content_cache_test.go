package fusefs

import (
	"context"
	"errors"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"

	"rsbx/internal/fsremote"
	"rsbx/internal/proto"
)

var errContentCacheDown = errors.New("daemon unreachable")

// contentCacheRemote adds remote read/write fault controls and the watcher
// hooks a real session connection provides.
type contentCacheRemote struct {
	*mappedRemote
	mu           sync.Mutex
	readFiles    int
	opens        int
	preads       int
	down         bool
	failWrites   bool
	tamperRead   bool
	watchTargets []string
	onWatch      []func([]string)
	onWatchFail  []func()
	onLost       []func()
	onForget     []func([]string)
}

func (r *contentCacheRemote) Do(req *proto.FxReq) (*proto.FxResp, error) {
	r.mu.Lock()
	switch req.Op {
	case proto.FxOpen:
		r.opens++
	case proto.FxPread:
		r.preads++
	}
	down, failWrites := r.down, r.failWrites
	r.mu.Unlock()
	if down {
		return nil, errContentCacheDown
	}
	if failWrites && (req.Op == proto.FxPwrite || req.Op == proto.FxFtruncate) {
		return nil, errors.New("remote write failed")
	}
	return r.mappedRemote.Do(req)
}

func (r *contentCacheRemote) ReadFile(p string) ([]byte, proto.Attr, error) {
	r.mu.Lock()
	r.readFiles++
	down, tamper := r.down, r.tamperRead
	r.mu.Unlock()
	if down {
		return nil, proto.Attr{}, errContentCacheDown
	}
	data, attr, err := r.mappedRemote.ReadFile(p)
	if err == nil && tamper {
		attr.Ino++
	}
	return data, attr, err
}

func (r *contentCacheRemote) WriteFile(p string, data []byte) error {
	return r.mappedRemote.WriteFile(p, data)
}

func (r *contentCacheRemote) SetWatchTargets(targets []string) {
	r.mu.Lock()
	r.watchTargets = append([]string(nil), targets...)
	r.mu.Unlock()
}

func (r *contentCacheRemote) OnWatch(fn func([]string)) {
	r.mu.Lock()
	r.onWatch = append(r.onWatch, fn)
	r.mu.Unlock()
}

func (r *contentCacheRemote) OnWatchFailure(fn func()) {
	r.mu.Lock()
	r.onWatchFail = append(r.onWatchFail, fn)
	r.mu.Unlock()
}

func (r *contentCacheRemote) OnLost(fn func()) {
	r.mu.Lock()
	r.onLost = append(r.onLost, fn)
	r.mu.Unlock()
}

func (r *contentCacheRemote) OnForget(fn func([]string)) {
	r.mu.Lock()
	r.onForget = append(r.onForget, fn)
	r.mu.Unlock()
}

func (r *contentCacheRemote) fireWatch(names []string) {
	r.mu.Lock()
	fns := append([]func([]string){}, r.onWatch...)
	r.mu.Unlock()
	for _, fn := range fns {
		fn(names)
	}
}

func (r *contentCacheRemote) fireWatchFailure() {
	r.mu.Lock()
	fns := append([]func(){}, r.onWatchFail...)
	r.mu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

func (r *contentCacheRemote) fireForget(names []string) {
	r.mu.Lock()
	fns := append([]func([]string){}, r.onForget...)
	r.mu.Unlock()
	for _, fn := range fns {
		fn(names)
	}
}

func (r *contentCacheRemote) fireLost() {
	r.mu.Lock()
	r.down = true
	fns := append([]func(){}, r.onLost...)
	r.mu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

func (r *contentCacheRemote) readCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.readFiles
}

func (r *contentCacheRemote) preadCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.preads
}

func newContentCacheRootAt(t *testing.T, remoteRoot string, policy *RemoteCachePolicy) (*Node, *contentCacheRemote, *mountState) {
	t.Helper()
	remote := &contentCacheRemote{mappedRemote: &mappedRemote{server: fsremote.NewServer(), root: remoteRoot}}
	root := NewRoot(&Layout{Remote: remote, RemoteCache: policy})
	if err := root.Err(); err != nil {
		root.Close()
		remote.server.Close()
		t.Fatal(err)
	}
	fs.NewNodeFS(root, &fs.Options{})
	t.Cleanup(func() {
		root.Close()
		remote.server.Close()
	})
	return root, remote, root.state
}

func newContentCacheRoot(t *testing.T, policy *RemoteCachePolicy) (*Node, *contentCacheRemote, *mountState) {
	return newContentCacheRootAt(t, t.TempDir(), policy)
}

func policyForTest(targets []string, maxBytes int64, maxAge time.Duration) *RemoteCachePolicy {
	return &RemoteCachePolicy{Targets: targets, MaxBytes: maxBytes, MaxAge: maxAge}
}

func readAllFromNode(t *testing.T, node *Node) []byte {
	t.Helper()
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatalf("open: %v", errno)
	}
	defer h.(*handle).Release(context.Background())
	var out fuse.AttrOut
	if errno := node.Getattr(context.Background(), h, &out); errno != 0 {
		t.Fatalf("handle stat: %v", errno)
	}
	buf := make([]byte, int(out.Size)+8)
	res, errno := node.Read(context.Background(), h, buf, 0)
	if errno != 0 {
		t.Fatalf("read: %v", errno)
	}
	defer res.Done()
	data, status := res.Bytes(buf)
	if status != fuse.OK {
		t.Fatalf("read result: %v", status)
	}
	return data
}

func handleContent(t *testing.T, node *Node, f fs.FileHandle) string {
	t.Helper()
	buf := make([]byte, 64)
	res, errno := node.Read(context.Background(), f, buf, 0)
	if errno != 0 {
		t.Fatalf("handle read: %v", errno)
	}
	defer res.Done()
	data, status := res.Bytes(buf)
	if status != fuse.OK {
		t.Fatalf("handle read result: %v", status)
	}
	return string(data)
}

func cacheEntry(t *testing.T, state *mountState, p string) bool {
	t.Helper()
	state.content.mu.Lock()
	defer state.content.mu.Unlock()
	_, ok := state.content.entries[p]
	return ok
}

func TestRemoteCacheTargets__MatchWholePathSegments(t *testing.T) {
	cache, err := compileRemoteCache(policyForTest([]string{"/root/skills", "/tasks/*/home/skills"}, 1<<20, 30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		p    string
		want bool
	}{
		{"/root/skills", true},
		{"/root/skills/a", true},
		{"/root/skills/sub/b", true},
		{"/root/skills-extra/a", false},
		{"/tasks/t1/home/skills", true},
		{"/tasks/t1/home/skills/x", true},
		{"/tasks/t1/home/skills-extra/x", false},
		{"/tasks/t1/homework", false},
	} {
		if got := cache.matches(tc.p); got != tc.want {
			t.Errorf("matches(%q) = %v, want %v", tc.p, got, tc.want)
		}
	}
}

func TestRemoteCachePolicyValidation__RejectsMalformedPolicy(t *testing.T) {
	for _, p := range []*RemoteCachePolicy{
		policyForTest([]string{"relative"}, 10, 30*time.Second),
		policyForTest([]string{"/root/[bad"}, 10, 30*time.Second),
		policyForTest([]string{"/root/../etc"}, 10, 30*time.Second),
		policyForTest([]string{"/root/skills"}, 0, 30*time.Second),
		policyForTest([]string{"/root/skills"}, 10, time.Second),
	} {
		if _, err := compileRemoteCache(p); err == nil {
			t.Errorf("invalid policy accepted: %+v", p)
		}
	}
	root := NewRoot(&Layout{RemoteCache: policyForTest([]string{"/root/skills"}, 10, time.Second)})
	if root.Err() == nil {
		root.Close()
		t.Fatal("layout with an invalid cache policy did not record an error")
	}
	root.Close()
}

func TestRemoteContentCache__RepeatReadServedFromSessionCache(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, policyForTest([]string{"/skills"}, 1<<20, 30*time.Second))
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("alpha"), 0o644)
	if got := remote.watchTargets; len(got) != 1 || got[0] != "/skills" {
		t.Fatalf("watcher targets = %v, want the configured target", got)
	}
	node, _ := lookupNode(t, root, "/skills/a")
	if got := string(readAllFromNode(t, node)); got != "alpha" {
		t.Fatalf("first read = %q", got)
	}
	if remote.readCount() != 1 {
		t.Fatalf("first read reached remote %d times", remote.readCount())
	}
	if got := string(readAllFromNode(t, node)); got != "alpha" {
		t.Fatalf("second read = %q", got)
	}
	if remote.readCount() != 1 {
		t.Fatalf("second read reached remote: %d reads", remote.readCount())
	}
	if state.content.bytes != 5 {
		t.Fatalf("cached bytes = %d, want 5", state.content.bytes)
	}

	// A path outside the configured targets must not enter the cache.
	daemonFile(t, remote.mappedRemote, "/other/b", []byte("beta"), 0o644)
	other, _ := lookupNode(t, root, "/other/b")
	_ = readAllFromNode(t, other)
	_ = readAllFromNode(t, other)
	if cacheEntry(t, state, "/other/b") {
		t.Fatal("a path outside the cache targets entered the content cache")
	}
}

func TestRemoteContentCache__WatcherInvalidationRefetchesOnNextRequest(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, policyForTest([]string{"/skills"}, 1<<20, 30*time.Second))
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("old!"), 0o644)
	node, _ := lookupNode(t, root, "/skills/a")
	if got := string(readAllFromNode(t, node)); got != "old!" {
		t.Fatalf("initial read = %q", got)
	}
	if err := os.WriteFile(remote.host("/skills/a"), []byte("new!"), 0o644); err != nil {
		t.Fatal(err)
	}
	remote.fireWatch([]string{"/skills/a"})
	if remote.readCount() != 1 {
		t.Fatalf("watcher notification pulled content eagerly: %d reads", remote.readCount())
	}
	if cacheEntry(t, state, "/skills/a") {
		t.Fatal("watcher notification kept the invalidated content entry")
	}
	fresh, _ := lookupNode(t, root, "/skills/a")
	if got := string(readAllFromNode(t, fresh)); got != "new!" {
		t.Fatalf("read after watcher notification = %q, want new content", got)
	}
	if remote.readCount() != 2 {
		t.Fatalf("read after invalidation did not refetch: %d reads", remote.readCount())
	}
}

func TestRemoteContentCache__WatcherDeleteMakesNextLookupMissing(t *testing.T) {
	root, remote, _ := newContentCacheRoot(t, policyForTest([]string{"/skills"}, 1<<20, 30*time.Second))
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("old!"), 0o644)
	node, _ := lookupNode(t, root, "/skills/a")
	_ = readAllFromNode(t, node)
	if err := os.Remove(remote.host("/skills/a")); err != nil {
		t.Fatal(err)
	}
	remote.fireWatch([]string{"/skills/a"})
	parent, _ := lookupNode(t, root, "/skills")
	var out fuse.EntryOut
	if _, errno := parent.Lookup(context.Background(), "a", &out); errno != syscall.ENOENT {
		t.Fatalf("lookup after watcher delete = %v, want ENOENT", errno)
	}
}

func TestRemoteContentCache__MaxAgeExpiryRevalidatesSameAttrReplacement(t *testing.T) {
	now := time.Now()
	root, remote, state := newContentCacheRoot(t, policyForTest([]string{"/skills"}, 1<<20, 2*time.Second))
	state.content.now = func() time.Time { return now }
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("old!"), 0o644)
	host := remote.host("/skills/a")
	info, err := os.Stat(host)
	if err != nil {
		t.Fatal(err)
	}
	node, _ := lookupNode(t, root, "/skills/a")
	if got := string(readAllFromNode(t, node)); got != "old!" {
		t.Fatalf("initial read = %q", got)
	}
	if err := os.WriteFile(host, []byte("new!"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(host, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	// Within max-age with no watcher notification the old bytes may be served.
	if got := string(readAllFromNode(t, node)); got != "old!" {
		t.Fatalf("read before max-age = %q, want stale bytes inside the bound", got)
	}
	now = now.Add(3 * time.Second)
	if got := string(readAllFromNode(t, node)); got != "new!" {
		t.Fatalf("read after max-age = %q, want revalidated remote bytes", got)
	}
	if remote.readCount() != 2 {
		t.Fatalf("read after max-age did not reach remote: %d reads", remote.readCount())
	}
}

func TestRemoteContentCache__FreshStatInvalidatesMismatchedSnapshot(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, policyForTest([]string{"/skills"}, 1<<20, 30*time.Second))
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("old!"), 0o644)
	host := remote.host("/skills/a")
	info, err := os.Stat(host)
	if err != nil {
		t.Fatal(err)
	}
	node, _ := lookupNode(t, root, "/skills/a")
	if got := string(readAllFromNode(t, node)); got != "old!" {
		t.Fatalf("initial read = %q", got)
	}
	if err := os.WriteFile(host, []byte("new-long"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(host, info.ModTime(), info.ModTime().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	// Simulate C-19 metadata expiry: the next stat must go remote.
	state.forgetResolve("/skills/a")
	var out fuse.AttrOut
	if errno := node.Getattr(context.Background(), nil, &out); errno != 0 {
		t.Fatalf("stat after metadata expiry: %v", errno)
	}
	if cacheEntry(t, state, "/skills/a") {
		t.Fatal("a changed remote attribute did not invalidate the cached content")
	}
	if out.Size != uint64(len("new-long")) {
		t.Fatalf("stat size = %d, want new size", out.Size)
	}
	if got := string(readAllFromNode(t, node)); got != "new-long" {
		t.Fatalf("read after stat mismatch = %q, want new content", got)
	}
	if remote.readCount() != 2 {
		t.Fatalf("read after stat mismatch did not refetch: %d reads", remote.readCount())
	}
}

func TestRemoteContentCache__CapacityEvictsLRUAndBypassesOversize(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, policyForTest([]string{"/skills"}, 10, 30*time.Second))
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("aaaaaa"), 0o644)
	daemonFile(t, remote.mappedRemote, "/skills/b", []byte("bbbbbb"), 0o644)
	daemonFile(t, remote.mappedRemote, "/skills/big", []byte("ccccccccccc"), 0o644)
	a, _ := lookupNode(t, root, "/skills/a")
	b, _ := lookupNode(t, root, "/skills/b")
	big, _ := lookupNode(t, root, "/skills/big")
	_ = readAllFromNode(t, a)
	_ = readAllFromNode(t, b)
	if state.content.bytes > 10 {
		t.Fatalf("cache bytes = %d, exceeds capacity 10", state.content.bytes)
	}
	if cacheEntry(t, state, "/skills/a") {
		t.Fatal("least-recently-used entry was not evicted")
	}
	if !cacheEntry(t, state, "/skills/b") {
		t.Fatal("newer entry was evicted instead")
	}
	_ = readAllFromNode(t, a)
	if remote.readCount() != 3 {
		t.Fatalf("evicted entry was not re-read from remote: %d reads", remote.readCount())
	}
	if got := string(readAllFromNode(t, big)); got != "ccccccccccc" {
		t.Fatalf("oversize file read = %q", got)
	}
	if remote.readCount() != 3 {
		t.Fatalf("oversize file was served through the content cache: %d ReadFile calls", remote.readCount())
	}
	if remote.preadCount() == 0 {
		t.Fatal("oversize file did not read directly from the remote descriptor")
	}
	if cacheEntry(t, state, "/skills/big") {
		t.Fatal("oversize file entered the content cache")
	}
	if state.content.bytes > 10 {
		t.Fatalf("cache bytes = %d after oversize bypass, exceeds capacity", state.content.bytes)
	}
}

func TestRemoteContentCache__WatcherFailureDisablesCacheAndFallsBack(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, policyForTest([]string{"/skills"}, 1<<20, 30*time.Second))
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("old!"), 0o644)
	node, _ := lookupNode(t, root, "/skills/a")
	_ = readAllFromNode(t, node)
	if err := os.WriteFile(remote.host("/skills/a"), []byte("new!"), 0o644); err != nil {
		t.Fatal(err)
	}
	remote.fireWatchFailure()
	state.content.mu.Lock()
	disabled, entries := state.content.disabled, len(state.content.entries)
	state.content.mu.Unlock()
	if !disabled {
		t.Fatal("watcher failure did not disable the content cache")
	}
	if entries != 0 {
		t.Fatalf("watcher failure left %d cache entries", entries)
	}
	var out fuse.AttrOut
	if errno := node.Getattr(context.Background(), nil, &out); errno != 0 {
		t.Fatalf("stat after watcher failure: %v", errno)
	}
	if got := string(readAllFromNode(t, node)); got != "new!" {
		t.Fatalf("read after watcher failure = %q, want direct remote bytes", got)
	}
	if remote.preadCount() == 0 {
		t.Fatal("fallback did not read directly from the remote descriptor")
	}
	_ = readAllFromNode(t, node)
	if cacheEntry(t, state, "/skills/a") {
		t.Fatal("content cache repopulated after a watcher failure")
	}
}

func TestRemoteContentCache__OpenHandleKeepsBytesAcrossPathInvalidation(t *testing.T) {
	root, remote, _ := newContentCacheRoot(t, policyForTest([]string{"/skills"}, 1<<20, 30*time.Second))
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("old!"), 0o644)
	node, _ := lookupNode(t, root, "/skills/a")
	held, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatalf("open: %v", errno)
	}
	defer held.(*handle).Release(context.Background())
	if got := handleContent(t, node, held); got != "old!" {
		t.Fatalf("open handle = %q", got)
	}
	if err := os.WriteFile(remote.host("/skills/a"), []byte("new!"), 0o644); err != nil {
		t.Fatal(err)
	}
	remote.fireWatch([]string{"/skills/a"})
	fresh, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatalf("reopen: %v", errno)
	}
	defer fresh.(*handle).Release(context.Background())
	if got := handleContent(t, node, fresh); got != "new!" {
		t.Fatalf("new named open = %q, want new bytes", got)
	}
	if got := handleContent(t, node, held); got != "old!" {
		t.Fatalf("already-open handle = %q, want bytes from open time", got)
	}
}

func TestRemoteContentCache__WriteThroughConfirmsRemoteAndInvalidates(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, policyForTest([]string{"/skills"}, 1<<20, 30*time.Second))
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("old!"), 0o644)
	node, _ := lookupNode(t, root, "/skills/a")
	if got := string(readAllFromNode(t, node)); got != "old!" {
		t.Fatalf("initial read = %q", got)
	}
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatalf("open writable: %v", errno)
	}
	if _, errno := node.Write(context.Background(), h, []byte("new!"), 0); errno != 0 {
		t.Fatalf("write: %v", errno)
	}
	_ = h.(*handle).Release(context.Background())
	if got, err := os.ReadFile(remote.host("/skills/a")); err != nil || string(got) != "new!" {
		t.Fatalf("remote bytes after write = %q, %v", got, err)
	}
	if cacheEntry(t, state, "/skills/a") {
		t.Fatal("write-through left the old content cached")
	}
	if got := string(readAllFromNode(t, node)); got != "new!" {
		t.Fatalf("read after write = %q, want written bytes", got)
	}

	// Remote write failure must fail explicitly and drop the affected entry.
	remote.mu.Lock()
	remote.failWrites = true
	remote.mu.Unlock()
	h2, _, errno := node.Open(context.Background(), uint32(os.O_RDWR))
	if errno != 0 {
		t.Fatalf("open writable for failing write: %v", errno)
	}
	if _, errno := node.Write(context.Background(), h2, []byte("bad!"), 0); errno == 0 {
		t.Fatal("write reported success when the remote failed")
	}
	_ = h2.(*handle).Release(context.Background())
	if cacheEntry(t, state, "/skills/a") {
		t.Fatal("failed write kept the affected cache entry")
	}
	if got := string(readAllFromNode(t, node)); got != "new!" {
		t.Fatalf("read after failed write = %q, want committed bytes", got)
	}
}

func TestRemoteContentCache__DisconnectDropsCacheAndFailsExplicitly(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, policyForTest([]string{"/skills"}, 1<<20, 30*time.Second))
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("old!"), 0o644)
	node, _ := lookupNode(t, root, "/skills/a")
	held, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatalf("open: %v", errno)
	}
	if got := handleContent(t, node, held); got != "old!" {
		t.Fatalf("cached handle = %q", got)
	}
	remote.fireLost()
	if !state.content.disabled {
		t.Fatal("disconnect did not disable the content cache")
	}
	if _, errno := node.Read(context.Background(), held, make([]byte, 4), 0); errno != syscall.EIO {
		t.Fatalf("cached handle read after disconnect = %v, want EIO", errno)
	}
	var out fuse.AttrOut
	if errno := node.Getattr(context.Background(), held, &out); errno != syscall.EIO {
		t.Fatalf("cached handle stat after disconnect = %v, want EIO", errno)
	}
	if _, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY)); errno == 0 {
		t.Fatal("open succeeded from cache after disconnect")
	}
	if errno := held.(*handle).Release(context.Background()); errno != 0 {
		t.Fatalf("read-only handle close after disconnect = %v, want success", errno)
	}
}

func TestRemoteContentCache__CommandForgetInvalidatesContent(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, policyForTest([]string{"/skills"}, 1<<20, 30*time.Second))
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("old!"), 0o644)
	node, _ := lookupNode(t, root, "/skills/a")
	_ = readAllFromNode(t, node)
	if err := os.WriteFile(remote.host("/skills/a"), []byte("new!"), 0o644); err != nil {
		t.Fatal(err)
	}
	remote.fireForget([]string{"/skills/a"})
	if cacheEntry(t, state, "/skills/a") {
		t.Fatal("session command invalidation kept cached content")
	}
	if got := string(readAllFromNode(t, node)); got != "new!" {
		t.Fatalf("read after command invalidation = %q", got)
	}
}

func TestRemoteContentCache__SessionsDoNotShareEntries(t *testing.T) {
	shared := t.TempDir()
	rootA, remoteA, _ := newContentCacheRootAt(t, shared, policyForTest([]string{"/skills"}, 1<<20, 30*time.Second))
	rootB, remoteB, stateB := newContentCacheRootAt(t, shared, policyForTest([]string{"/skills"}, 1<<20, 30*time.Second))
	daemonFile(t, remoteA.mappedRemote, "/skills/a", []byte("shared"), 0o644)
	nodeA, _ := lookupNode(t, rootA, "/skills/a")
	if got := string(readAllFromNode(t, nodeA)); got != "shared" {
		t.Fatalf("session A read = %q", got)
	}
	nodeB, _ := lookupNode(t, rootB, "/skills/a")
	if got := string(readAllFromNode(t, nodeB)); got != "shared" {
		t.Fatalf("session B read = %q", got)
	}
	if remoteB.readCount() != 1 {
		t.Fatalf("session B reused another session's cache: %d remote reads", remoteB.readCount())
	}
	if stateB.content.bytes != int64(len("shared")) {
		t.Fatalf("session B cache bytes = %d", stateB.content.bytes)
	}
}

func TestRemoteContentCache__DefaultOffKeepsReadsRemote(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, nil)
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("alpha"), 0o644)
	node, _ := lookupNode(t, root, "/skills/a")
	_ = readAllFromNode(t, node)
	_ = readAllFromNode(t, node)
	if state.content != nil {
		t.Fatal("content cache allocated without configured targets")
	}
	if remote.preadCount() < 2 {
		t.Fatalf("default-off reads hit remote %d times, want every read remote", remote.preadCount())
	}
	if len(remote.watchTargets) != 0 {
		t.Fatalf("watcher subscribed without content cache targets: %v", remote.watchTargets)
	}
}

func TestRemoteCachePolicy__RootTargetAndBlankTargets(t *testing.T) {
	cache, err := compileRemoteCache(policyForTest([]string{" ", "/"}, 10, 30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/", "/a", "/a/b"} {
		if !cache.matches(p) {
			t.Errorf("root target did not match %q", p)
		}
	}
	if got := cacheSegments("/"); got != nil {
		t.Fatalf("segments of / = %v", got)
	}
	empty, err := compileRemoteCache(policyForTest([]string{" "}, 10, 30*time.Second))
	if err != nil || empty != nil {
		t.Fatalf("blank targets = %v, %v", empty, err)
	}
	// Trailing slashes are cleaned before matching.
	clean, err := compileRemoteCache(policyForTest([]string{"/root/skills/"}, 10, 30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if !clean.matches("/root/skills") || !clean.matches("/root/skills/a") || clean.matches("/root/skills-extra") {
		t.Fatal("cleaned literal target matched incorrectly")
	}
}

func TestContentCacheDirect__NilDisabledAndCapacityEdges(t *testing.T) {
	var nilCache *contentCache
	if nilCache.matches("/a") {
		t.Fatal("nil cache matched")
	}
	if _, _, ok := nilCache.lookup("/a"); ok {
		t.Fatal("nil cache returned a hit")
	}
	nilCache.put("/a", []byte("x"), proto.Attr{})
	nilCache.invalidate("/a")
	nilCache.invalidateTree("/a")
	nilCache.clear()
	nilCache.disable()
	nilCache.reconcile("/a", proto.Attr{})

	cc, err := compileRemoteCache(policyForTest([]string{"/root"}, 10, 30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	// Replacing an entry with a larger-than-capacity body removes the old one
	// instead of keeping stale bytes or exceeding the limit.
	cc.put("/root/a", []byte("123456"), proto.Attr{Size: 6})
	cc.put("/root/a", []byte("01234567890"), proto.Attr{Size: 11})
	if cc.bytes != 0 || len(cc.entries) != 0 {
		t.Fatalf("oversize replace left bytes=%d entries=%d", cc.bytes, len(cc.entries))
	}
	// A path outside the targets is not stored.
	cc.put("/elsewhere/a", []byte("x"), proto.Attr{Size: 1})
	if len(cc.entries) != 0 {
		t.Fatal("path outside targets stored")
	}
	// Replacing an existing entry with a same-size body updates bytes.
	cc.put("/root/a", []byte("123456"), proto.Attr{Size: 6})
	cc.put("/root/a", []byte("abcdef"), proto.Attr{Size: 6})
	if cc.bytes != 6 || string(cc.entries["/root/a"].data) != "abcdef" {
		t.Fatalf("replace bytes=%d data=%q", cc.bytes, cc.entries["/root/a"].data)
	}
	// Disabled caches refuse lookup and store.
	cc.disable()
	if cc.matches("/root/a") {
		t.Fatal("disabled cache matched")
	}
	cc.put("/root/b", []byte("x"), proto.Attr{Size: 1})
	if len(cc.entries) != 0 || cc.bytes != 0 {
		t.Fatal("disabled cache stored an entry")
	}
	// A zero-capacity cache cannot evict its way to fit anything.
	zero := &contentCache{targets: []cacheTarget{{literal: "/root"}}, maxBytes: 0, maxAge: 30 * time.Second, entries: map[string]*contentEntry{}, now: time.Now}
	zero.put("/root/a", []byte("x"), proto.Attr{Size: 1})
	if len(zero.entries) != 0 {
		t.Fatal("zero-capacity cache stored an entry")
	}
	// Disabled caches answer no hits.
	disabled, err := compileRemoteCache(policyForTest([]string{"/root"}, 10, 30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	disabled.put("/root/a", []byte("x"), proto.Attr{Size: 1})
	disabled.disable()
	if _, _, ok := disabled.lookup("/root/a"); ok {
		t.Fatal("disabled cache returned a hit")
	}
	// Inconsistent byte accounting is clamped rather than going negative, and
	// an impossible over-capacity state refuses to loop forever.
	clamp := &contentCache{
		targets: []cacheTarget{{literal: "/root"}}, maxBytes: 10, maxAge: 30 * time.Second,
		entries: map[string]*contentEntry{"/root/a": {data: []byte("12345")}},
		bytes:   1, now: time.Now,
	}
	clamp.invalidate("/root/a")
	if clamp.bytes != 0 {
		t.Fatalf("clamped bytes = %d", clamp.bytes)
	}
	inflated := &contentCache{
		targets: []cacheTarget{{literal: "/root"}}, maxBytes: 5, maxAge: 30 * time.Second,
		entries: map[string]*contentEntry{}, bytes: 6, now: time.Now,
	}
	inflated.put("/root/a", []byte("x"), proto.Attr{Size: 1})
	if len(inflated.entries) != 0 {
		t.Fatal("over-capacity state stored an entry")
	}
	if got := (&mountState{}).cacheCapacity(); got != 0 {
		t.Fatalf("nil content capacity = %d", got)
	}
}

func TestRemoteContentCache__StaleSnapshotsReportEstale(t *testing.T) {
	t.Run("retained metadata", func(t *testing.T) {
		root, remote, state := newContentCacheRoot(t, policyForTest([]string{"/skills"}, 1<<20, 30*time.Second))
		daemonFile(t, remote.mappedRemote, "/skills/a", []byte("alpha"), 0o644)
		node, _ := lookupNode(t, root, "/skills/a")
		_ = readAllFromNode(t, node)
		state.cacheMu.Lock()
		held := state.resolved["/skills/a"]
		held.src.attr.Ino++
		state.resolved["/skills/a"] = held
		state.cacheMu.Unlock()
		if _, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY)); errno != syscall.ESTALE {
			t.Fatalf("open with mismatched retained metadata = %v, want ESTALE", errno)
		}
		if cacheEntry(t, state, "/skills/a") {
			t.Fatal("stale retained metadata left the content cache entry in place")
		}
	})

	t.Run("fresh stat", func(t *testing.T) {
		root, remote, state := newContentCacheRoot(t, policyForTest([]string{"/skills"}, 1<<20, 30*time.Second))
		daemonFile(t, remote.mappedRemote, "/skills/a", []byte("alpha"), 0o644)
		node, _ := lookupNode(t, root, "/skills/a")
		_ = readAllFromNode(t, node)
		state.forgetResolve("/skills/a")
		node.src.attr.Ino++
		if _, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY)); errno != syscall.ESTALE {
			t.Fatalf("open with mismatched fresh stat = %v, want ESTALE", errno)
		}
		if cacheEntry(t, state, "/skills/a") {
			t.Fatal("stale fresh stat left the content cache entry in place")
		}
	})

	t.Run("cached snapshot", func(t *testing.T) {
		root, remote, state := newContentCacheRoot(t, policyForTest([]string{"/skills"}, 1<<20, 30*time.Second))
		daemonFile(t, remote.mappedRemote, "/skills/a", []byte("alpha"), 0o644)
		node, _ := lookupNode(t, root, "/skills/a")
		_ = readAllFromNode(t, node)
		state.content.mu.Lock()
		state.content.entries["/skills/a"].attr.Ino++
		state.content.mu.Unlock()
		if _, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY)); errno != syscall.ESTALE {
			t.Fatalf("open with mismatched cached snapshot = %v, want ESTALE", errno)
		}
		if cacheEntry(t, state, "/skills/a") {
			t.Fatal("stale cached snapshot left the content cache entry in place")
		}
		if got := string(readAllFromNode(t, node)); got != "alpha" {
			t.Fatalf("read after stale snapshot invalidation = %q, want alpha", got)
		}
	})
}

func TestRemoteContentCache__ReadFileFailureWithRetainedMetadata(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, policyForTest([]string{"/skills"}, 1<<20, 30*time.Second))
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("alpha"), 0o644)
	node, _ := lookupNode(t, root, "/skills/a")
	remote.mu.Lock()
	remote.down = true
	remote.mu.Unlock()
	if _, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY)); errno == 0 {
		t.Fatal("open succeeded when the remote content read failed")
	}
	if cacheEntry(t, state, "/skills/a") {
		t.Fatal("failed content read stored a cache entry")
	}
}

func TestRemoteContentCache__OpenRejectsMissingReplacedAndFailedRemote(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, policyForTest([]string{"/skills"}, 1<<20, 30*time.Second))
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("alpha"), 0o644)
	node, _ := lookupNode(t, root, "/skills/a")

	// Missing after metadata expiry: openCachedRemote stats the remote again.
	if err := os.Remove(remote.host("/skills/a")); err != nil {
		t.Fatal(err)
	}
	state.forgetResolve("/skills/a")
	if _, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY)); errno != syscall.ENOENT {
		t.Fatalf("open of removed target = %v, want ENOENT", errno)
	}

	// Replaced with a different inode before metadata expiry: the stale node
	// reports ESTALE so the kernel resolves the name again.
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("beta"), 0o644)
	fresh, _ := lookupNode(t, root, "/skills/a")
	// Create the replacement while the old inode still exists, then rename it
	// over the name: the inode cannot be a reused copy of the deleted one.
	daemonFile(t, remote.mappedRemote, "/skills/a.next", []byte("beta"), 0o644)
	if err := os.Rename(remote.host("/skills/a.next"), remote.host("/skills/a")); err != nil {
		t.Fatal(err)
	}
	state.forgetResolve("/skills/a")
	if _, _, errno := fresh.Open(context.Background(), uint32(os.O_RDONLY)); errno != syscall.ESTALE {
		t.Fatalf("open of replaced inode = %v, want ESTALE", errno)
	}

	// A remote read failure is explicit and leaves no cache entry.
	downNode, _ := lookupNode(t, root, "/skills/a")
	remote.mu.Lock()
	remote.down = true
	remote.mu.Unlock()
	if _, _, errno := downNode.Open(context.Background(), uint32(os.O_RDONLY)); errno == 0 {
		t.Fatal("open succeeded while the remote read failed")
	}
	if cacheEntry(t, state, "/skills/a") {
		t.Fatal("failed remote read left a cache entry")
	}
}

func TestRemoteContentCache__ReadFileVersionMismatchIsStale(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, policyForTest([]string{"/skills"}, 1<<20, 30*time.Second))
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("alpha"), 0o644)
	node, _ := lookupNode(t, root, "/skills/a")
	remote.mu.Lock()
	remote.tamperRead = true
	remote.mu.Unlock()
	if _, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY)); errno != syscall.ESTALE {
		t.Fatalf("open with changed remote identity = %v, want ESTALE", errno)
	}
	if cacheEntry(t, state, "/skills/a") {
		t.Fatal("stale read stored a cache entry")
	}
}

func TestRemoteContentCache__StatDeleteInvalidatesCachedContent(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, policyForTest([]string{"/skills"}, 1<<20, 30*time.Second))
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("alpha"), 0o644)
	node, _ := lookupNode(t, root, "/skills/a")
	_ = readAllFromNode(t, node)
	if !cacheEntry(t, state, "/skills/a") {
		t.Fatal("read did not populate cache")
	}
	if err := os.Remove(remote.host("/skills/a")); err != nil {
		t.Fatal(err)
	}
	state.forgetResolve("/skills/a")
	var out fuse.AttrOut
	if errno := node.Getattr(context.Background(), nil, &out); errno != syscall.ENOENT {
		t.Fatalf("stat of removed file = %v, want ENOENT", errno)
	}
	if cacheEntry(t, state, "/skills/a") {
		t.Fatal("remote ENOENT left a stale cache entry")
	}
}
