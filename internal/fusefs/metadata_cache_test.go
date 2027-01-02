package fusefs

import (
	"context"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hanwen/go-fuse/v2/fuse"

	"rsbx/internal/proto"
)

func countRemoteOps(remote *mappedRemote, op byte) int {
	count := 0
	for _, req := range remote.calls {
		if req.Op == op {
			count++
		}
	}
	return count
}

func metadataCachePolicy(metaTargets []string, maxBytes int64, metadataMaxAge time.Duration) *RemoteCachePolicy {
	return &RemoteCachePolicy{MetadataTargets: metaTargets, MaxBytes: maxBytes, MetadataMaxAge: metadataMaxAge}
}

func TestMetadataCachePolicy__CompilesMetadataTargets(t *testing.T) {
	cache, err := compileRemoteCache(metadataCachePolicy([]string{"/data/cachetest", "/tasks/*/home/meta"}, 1<<20, 30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		p    string
		want bool
	}{
		{"/data/cachetest", true},
		{"/data/cachetest/file", true},
		{"/data/cachetest-extra/file", false},
		{"/tasks/t1/home/meta", true},
		{"/tasks/t1/home/meta/x", true},
		{"/data/other", false},
	} {
		if got := cache.matchesMeta(tc.p); got != tc.want {
			t.Errorf("matchesMeta(%q) = %v, want %v", tc.p, got, tc.want)
		}
	}
	if cache.matches("/data/cachetest") {
		t.Fatal("metadata-only targets enabled the content cache")
	}
	for _, p := range []*RemoteCachePolicy{
		metadataCachePolicy([]string{"relative"}, 10, 30*time.Second),
		metadataCachePolicy([]string{"/root/[bad"}, 10, 30*time.Second),
		metadataCachePolicy([]string{"/root/../etc"}, 10, 30*time.Second),
		metadataCachePolicy([]string{"/meta"}, 0, 30*time.Second),
		metadataCachePolicy([]string{"/meta"}, 10, time.Second),
	} {
		if _, err := compileRemoteCache(p); err == nil {
			t.Errorf("invalid metadata policy accepted: %+v", p)
		}
	}
}

func TestMetadataCache__RetainsLookupForMetadataMaxAgeWithoutRenewal(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, metadataCachePolicy([]string{"/meta"}, 1<<20, 30*time.Second))
	now := time.Now()
	state.content.now = func() time.Time { return now }
	daemonFile(t, remote.mappedRemote, "/meta/a", []byte("alpha"), 0o644)
	parent, _ := lookupNode(t, root, "/meta")
	var out fuse.EntryOut
	if _, errno := parent.Lookup(context.Background(), "a", &out); errno != 0 {
		t.Fatal(errno)
	}
	stats := countRemoteOps(remote.mappedRemote, proto.FxStat)
	if held, ok := state.resolved["/meta/a"]; !ok || !held.meta {
		t.Fatalf("metadata lookup not retained for metadata_max_age: %+v", held)
	}
	now = now.Add(20 * time.Second)
	out = fuse.EntryOut{}
	if _, errno := parent.Lookup(context.Background(), "a", &out); errno != 0 {
		t.Fatal(errno)
	}
	if got := countRemoteOps(remote.mappedRemote, proto.FxStat); got != stats {
		t.Fatalf("lookup inside metadata_max_age reached remote: %d -> %d stats", stats, got)
	}
	now = now.Add(11 * time.Second)
	out = fuse.EntryOut{}
	if _, errno := parent.Lookup(context.Background(), "a", &out); errno != 0 {
		t.Fatal(errno)
	}
	if got := countRemoteOps(remote.mappedRemote, proto.FxStat); got != stats+1 {
		t.Fatalf("lookup after metadata_max_age = %d stats, want %d", got, stats+1)
	}
}

func TestMetadataCache__NegativeLookupIsNotRetained(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, metadataCachePolicy([]string{"/meta"}, 1<<20, 30*time.Second))
	daemonFile(t, remote.mappedRemote, "/meta/present", []byte("x"), 0o644)
	parent, _ := lookupNode(t, root, "/meta")
	stats := countRemoteOps(remote.mappedRemote, proto.FxStat)
	var out fuse.EntryOut
	for i := 0; i < 2; i++ {
		if _, errno := parent.Lookup(context.Background(), "missing", &out); errno != syscall.ENOENT {
			t.Fatalf("missing lookup %d = %v, want ENOENT", i, errno)
		}
	}
	if got := countRemoteOps(remote.mappedRemote, proto.FxStat); got != stats+2 {
		t.Fatalf("negative lookup was retained: %d -> %d stats", stats, got)
	}
	if _, ok := state.resolved["/meta/missing"]; ok {
		t.Fatal("missing name entered retained metadata")
	}
}

func TestMetadataCache__SharesBudgetWithContentCache(t *testing.T) {
	t.Run("content evicts older metadata", func(t *testing.T) {
		root, remote, state := newContentCacheRoot(t, &RemoteCachePolicy{
			Targets: []string{"/data"}, MetadataTargets: []string{"/meta"},
			MaxBytes: 64, MaxAge: 30 * time.Second, MetadataMaxAge: 30 * time.Second,
		})
		now := time.Now()
		state.content.now = func() time.Time { return now }
		daemonFile(t, remote.mappedRemote, "/meta/a", []byte("x"), 0o644)
		daemonFile(t, remote.mappedRemote, "/data/f", []byte(strings.Repeat("b", 60)), 0o644)
		metaParent, _ := lookupNode(t, root, "/meta")
		var out fuse.EntryOut
		if _, errno := metaParent.Lookup(context.Background(), "a", &out); errno != 0 {
			t.Fatal(errno)
		}
		dataNode, _ := lookupNode(t, root, "/data/f")
		if got := len(readAllFromNode(t, dataNode)); got != 60 {
			t.Fatalf("read = %d bytes", got)
		}
		if !cacheEntry(t, state, "/data/f") {
			t.Fatal("content entry missing after read")
		}
		if state.content.metaBytes != 0 {
			t.Fatalf("content admission kept older metadata budget: %d", state.content.metaBytes)
		}
		metaStats := countRemoteOps(remote.mappedRemote, proto.FxStat)
		out = fuse.EntryOut{}
		if _, errno := metaParent.Lookup(context.Background(), "a", &out); errno != 0 {
			t.Fatal(errno)
		}
		if got := countRemoteOps(remote.mappedRemote, proto.FxStat); got != metaStats+1 {
			t.Fatalf("evicted metadata answer was served from retention: stats %d -> %d", metaStats, got)
		}
	})

	t.Run("metadata evicts older content", func(t *testing.T) {
		root, remote, state := newContentCacheRoot(t, &RemoteCachePolicy{
			Targets: []string{"/data"}, MetadataTargets: []string{"/meta"},
			MaxBytes: 64, MaxAge: 30 * time.Second, MetadataMaxAge: 30 * time.Second,
		})
		now := time.Now()
		state.content.now = func() time.Time { return now }
		daemonFile(t, remote.mappedRemote, "/data/f", []byte(strings.Repeat("b", 60)), 0o644)
		daemonFile(t, remote.mappedRemote, "/meta/bb", []byte("x"), 0o644)
		dataNode, _ := lookupNode(t, root, "/data/f")
		_ = readAllFromNode(t, dataNode)
		if !cacheEntry(t, state, "/data/f") {
			t.Fatal("content entry missing after read")
		}
		metaParent, _ := lookupNode(t, root, "/meta")
		var out fuse.EntryOut
		if _, errno := metaParent.Lookup(context.Background(), "bb", &out); errno != 0 {
			t.Fatal(errno)
		}
		if cacheEntry(t, state, "/data/f") {
			t.Fatal("metadata admission did not evict older content entry")
		}
		if _, ok := state.resolved["/meta/bb"]; !ok {
			t.Fatal("metadata entry missing")
		}
	})
}

func TestMetadataCache__EntryLargerThanBudgetIsNotRetained(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, metadataCachePolicy([]string{"/meta"}, 4, 30*time.Second))
	daemonFile(t, remote.mappedRemote, "/meta/a", []byte("alpha"), 0o644)
	parent, _ := lookupNode(t, root, "/meta")
	var out fuse.EntryOut
	if _, errno := parent.Lookup(context.Background(), "a", &out); errno != 0 {
		t.Fatal(errno)
	}
	stats := countRemoteOps(remote.mappedRemote, proto.FxStat)
	if _, errno := parent.Lookup(context.Background(), "a", &out); errno != 0 {
		t.Fatal(errno)
	}
	if got := countRemoteOps(remote.mappedRemote, proto.FxStat); got != stats+1 {
		t.Fatalf("oversize metadata entry was retained: %d -> %d stats", stats, got)
	}
	if _, ok := state.resolved["/meta/a"]; ok {
		t.Fatal("oversize metadata entry stored")
	}
}

func TestMetadataCache__WatcherInvalidationLeavesUnrelatedContentCache(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, &RemoteCachePolicy{
		Targets: []string{"/skills"}, MetadataTargets: []string{"/meta"},
		MaxBytes: 1 << 20, MaxAge: 30 * time.Second, MetadataMaxAge: 30 * time.Second,
	})
	daemonFile(t, remote.mappedRemote, "/skills/a", []byte("alpha"), 0o644)
	daemonFile(t, remote.mappedRemote, "/meta/b", []byte("old!"), 0o644)
	skillNode, _ := lookupNode(t, root, "/skills/a")
	if got := string(readAllFromNode(t, skillNode)); got != "alpha" {
		t.Fatalf("initial read = %q", got)
	}
	if remote.readCount() != 1 {
		t.Fatalf("initial read count = %d", remote.readCount())
	}
	metaParent, _ := lookupNode(t, root, "/meta")
	var out fuse.EntryOut
	if _, errno := metaParent.Lookup(context.Background(), "b", &out); errno != 0 {
		t.Fatal(errno)
	}
	gen := state.content.generation()
	if err := os.WriteFile(remote.host("/meta/b"), []byte("new!"), 0o644); err != nil {
		t.Fatal(err)
	}
	remote.fireWatch([]string{"/meta/b"})
	if state.content.generation() != gen {
		t.Fatalf("metadata watcher notification bumped content generation: %d -> %d", gen, state.content.generation())
	}
	if _, ok := state.retainedResolve("/meta/b"); ok {
		t.Fatal("watcher notification kept retained metadata")
	}
	if !cacheEntry(t, state, "/skills/a") {
		t.Fatal("metadata-target notification dropped unrelated content entry")
	}
	if got := string(readAllFromNode(t, skillNode)); got != "alpha" {
		t.Fatalf("unrelated content read after metadata notification = %q", got)
	}
	if remote.readCount() != 1 {
		t.Fatalf("unrelated content re-read after metadata notification: %d reads", remote.readCount())
	}
}

func TestMetadataCache__WatcherFailureFallsBackToOneSecondRetention(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, metadataCachePolicy([]string{"/meta"}, 1<<20, 30*time.Second))
	now := time.Now()
	state.content.now = func() time.Time { return now }
	daemonFile(t, remote.mappedRemote, "/meta/a", []byte("alpha"), 0o644)
	parent, _ := lookupNode(t, root, "/meta")
	var out fuse.EntryOut
	if _, errno := parent.Lookup(context.Background(), "a", &out); errno != 0 {
		t.Fatal(errno)
	}
	if held, ok := state.resolved["/meta/a"]; !ok || !held.meta {
		t.Fatal("metadata lookup not retained")
	}
	remote.fireWatchFailure()
	if _, ok := state.retainedResolve("/meta/a"); ok {
		t.Fatal("watcher failure kept metadata answer")
	}
	if state.content.matchesMeta("/meta/a") {
		t.Fatal("metadata cache still enabled after watcher failure")
	}
	out = fuse.EntryOut{}
	if _, errno := parent.Lookup(context.Background(), "a", &out); errno != 0 {
		t.Fatal(errno)
	}
	held, ok := state.resolved["/meta/a"]
	if !ok || held.meta {
		t.Fatalf("fallback entry = %+v, want default C-19 retention", held)
	}
	if remaining := time.Until(held.until); remaining <= 0 || remaining > time.Second+200*time.Millisecond {
		t.Fatalf("fallback window = %v, want default one second", remaining)
	}
}

func TestMetadataCache__WatcherSubscribesMetadataTargets(t *testing.T) {
	_, remote, _ := newContentCacheRoot(t, &RemoteCachePolicy{
		Targets: []string{"/skills"}, MetadataTargets: []string{"/meta"},
		MaxBytes: 1 << 20, MaxAge: 30 * time.Second, MetadataMaxAge: 30 * time.Second,
	})
	if got := remote.watchTargets; len(got) != 2 || got[0] != "/skills" || got[1] != "/meta" {
		t.Fatalf("watch targets = %v, want content and metadata targets", got)
	}
	_, metaOnly, _ := newContentCacheRoot(t, metadataCachePolicy([]string{"/meta"}, 1<<20, 30*time.Second))
	if got := metaOnly.watchTargets; len(got) != 1 || got[0] != "/meta" {
		t.Fatalf("metadata-only watch targets = %v", got)
	}
}

func TestMetadataCache__RetainsListingForMetadataMaxAge(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, metadataCachePolicy([]string{"/meta"}, 1<<20, 30*time.Second))
	now := time.Now()
	state.content.now = func() time.Time { return now }
	daemonFile(t, remote.mappedRemote, "/meta/a", []byte("alpha"), 0o644)
	daemonFile(t, remote.mappedRemote, "/meta/b", []byte("beta"), 0o644)
	dirNode, _ := lookupNode(t, root, "/meta")
	list := func() error {
		f, _, errno := dirNode.OpendirHandle(context.Background(), 0)
		if errno != 0 {
			return errno
		}
		h := f.(*handle)
		defer h.Release(context.Background())
		if errno := h.loadEntries(); errno != 0 {
			return errno
		}
		return nil
	}
	if err := list(); err != nil {
		t.Fatal(err)
	}
	first := countRemoteOps(remote.mappedRemote, proto.FxList)
	if first == 0 {
		t.Fatal("first listing did not reach remote")
	}
	listingMeta := false
	for _, held := range state.listings {
		if held.at == "/meta" && held.meta {
			listingMeta = true
		}
	}
	if !listingMeta {
		t.Fatalf("listing not retained as metadata: %+v", state.listings)
	}
	if child, ok := state.resolved["/meta/a"]; !ok || !child.meta {
		t.Fatalf("prefilled child not retained as metadata: %+v", child)
	}
	now = now.Add(20 * time.Second)
	if err := list(); err != nil {
		t.Fatal(err)
	}
	if got := countRemoteOps(remote.mappedRemote, proto.FxList); got != first {
		t.Fatalf("listing inside metadata_max_age reached remote: %d -> %d", first, got)
	}
	now = now.Add(11 * time.Second)
	if err := list(); err != nil {
		t.Fatal(err)
	}
	if got := countRemoteOps(remote.mappedRemote, proto.FxList); got != first+1 {
		t.Fatalf("listing after metadata_max_age = %d, want %d", got, first+1)
	}
}

func TestMetadataCache__WriteInvalidatesRetainedMetadata(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, metadataCachePolicy([]string{"/meta"}, 1<<20, 30*time.Second))
	daemonFile(t, remote.mappedRemote, "/meta/a", []byte("old!"), 0o644)
	node, _ := lookupNode(t, root, "/meta/a")
	if _, ok := state.retainedResolve("/meta/a"); !ok {
		t.Fatal("metadata lookup not retained")
	}
	h, _, errno := node.Open(context.Background(), uint32(os.O_WRONLY))
	if errno != 0 {
		t.Fatal(errno)
	}
	if _, errno := node.Write(context.Background(), h, []byte("new!"), 0); errno != 0 {
		t.Fatal(errno)
	}
	h.(*handle).Release(context.Background())
	if _, ok := state.retainedResolve("/meta/a"); ok {
		t.Fatal("same-session write kept retained metadata for the written path")
	}
}

func TestMetadataCache__OpenIdentityMismatchDropsRetainedMetadata(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, metadataCachePolicy([]string{"/meta"}, 1<<20, 30*time.Second))
	daemonFile(t, remote.mappedRemote, "/meta/held", []byte("original"), 0o644)
	daemonFile(t, remote.mappedRemote, "/meta/new", []byte("replacement"), 0o644)
	node, _ := lookupNode(t, root, "/meta/held")
	if _, ok := state.retainedResolve("/meta/held"); !ok {
		t.Fatal("metadata lookup not retained")
	}
	if err := os.Rename(remote.host("/meta/new"), remote.host("/meta/held")); err != nil {
		t.Fatal(err)
	}
	if _, _, errno := node.Open(context.Background(), uint32(os.O_WRONLY)); errno != syscall.ESTALE {
		t.Fatalf("replaced metadata target open = %v, want ESTALE", errno)
	}
	if _, ok := state.retainedResolve("/meta/held"); ok {
		t.Fatal("identity mismatch kept retained metadata")
	}
}

func TestMetadataCache__ReadRefreshesRetainedAttributes(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, metadataCachePolicy([]string{"/meta"}, 1<<20, 30*time.Second))
	now := time.Now()
	state.content.now = func() time.Time { return now }
	daemonFile(t, remote.mappedRemote, "/meta/a", []byte("old-bytes-here"), 0o644)
	node, _ := lookupNode(t, root, "/meta/a")
	held, ok := state.resolved["/meta/a"]
	if !ok || !held.meta {
		t.Fatalf("metadata lookup not retained: %+v", held)
	}
	now = now.Add(10 * time.Second)
	if got := readAllFromNode(t, node); string(got) != "old-bytes-here" {
		t.Fatalf("read = %q", got)
	}
	if again, ok := state.resolved["/meta/a"]; !ok || !again.until.Equal(held.until) {
		t.Fatalf("unchanged open moved the window: %v -> %v", held.until, again.until)
	}
	parent, _ := lookupNode(t, root, "/meta")
	stats := countRemoteOps(remote.mappedRemote, proto.FxStat)
	now = held.until
	var out fuse.EntryOut
	if _, errno := parent.Lookup(context.Background(), "a", &out); errno != 0 {
		t.Fatal(errno)
	}
	if got := countRemoteOps(remote.mappedRemote, proto.FxStat); got != stats+1 {
		t.Fatalf("lookup at the unchanged deadline = %d stats, want %d", got, stats+1)
	}
	if err := os.WriteFile(remote.host("/meta/a"), []byte("new-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := readAllFromNode(t, node); string(got) != "new-bytes" {
		t.Fatalf("read after host change = %q", got)
	}
	var attr fuse.AttrOut
	if errno := node.Getattr(context.Background(), nil, &attr); errno != 0 {
		t.Fatal(errno)
	}
	if attr.Size != uint64(len("new-bytes")) {
		t.Fatalf("stat after read = %d bytes, want %d", attr.Size, len("new-bytes"))
	}
}

func TestMetadataCache__ReadRefreshesRetainedMtime(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, metadataCachePolicy([]string{"/meta"}, 1<<20, 30*time.Second))
	now := time.Now()
	state.content.now = func() time.Time { return now }
	daemonFile(t, remote.mappedRemote, "/meta/a", []byte("0123456789"), 0o644)
	node, _ := lookupNode(t, root, "/meta/a")
	if _, ok := state.resolved["/meta/a"]; !ok {
		t.Fatal("metadata lookup not retained")
	}
	stamp := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(remote.host("/meta/a"), stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if got := readAllFromNode(t, node); len(got) != 10 {
		t.Fatalf("read = %q", got)
	}
	var out fuse.AttrOut
	if errno := node.Getattr(context.Background(), nil, &out); errno != 0 {
		t.Fatal(errno)
	}
	if out.Mtime != uint64(stamp.Unix()) {
		t.Fatalf("stat mtime after same-size read = %d, want %d", out.Mtime, stamp.Unix())
	}
}

func TestMetadataCache__ReadRefreshesRetainedPermissions(t *testing.T) {
	root, remote, state := newContentCacheRoot(t, metadataCachePolicy([]string{"/meta"}, 1<<20, 30*time.Second))
	now := time.Now()
	state.content.now = func() time.Time { return now }
	daemonFile(t, remote.mappedRemote, "/meta/a", []byte("0123456789"), 0o644)
	node, _ := lookupNode(t, root, "/meta/a")
	held, ok := state.resolved["/meta/a"]
	if !ok || !held.meta {
		t.Fatalf("metadata lookup not retained: %+v", held)
	}
	if err := os.Chmod(remote.host("/meta/a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readAllFromNode(t, node); len(got) != 10 {
		t.Fatalf("read = %q", got)
	}
	var out fuse.AttrOut
	if errno := node.Getattr(context.Background(), nil, &out); errno != 0 {
		t.Fatal(errno)
	}
	if got := out.Mode & 0o777; got != 0o600 {
		t.Fatalf("stat mode after permission change = %#o, want %#o", got, 0o600)
	}
}

func TestMetadataCache__CreatedOrVolatileOpenIsNotRetained(t *testing.T) {
	for _, tc := range []struct {
		name              string
		created, volatile bool
	}{
		{name: "created", created: true},
		{name: "volatile", volatile: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, remote, state := newContentCacheRoot(t, metadataCachePolicy([]string{"/meta"}, 1<<20, 30*time.Second))
			daemonFile(t, remote.mappedRemote, "/meta/a", []byte("alpha"), 0o644)
			node, _ := lookupNode(t, root, "/meta/a")
			if _, ok := state.resolved["/meta/a"]; !ok {
				t.Fatal("metadata lookup not retained")
			}
			remote.mu.Lock()
			remote.reply = func(req *proto.FxReq, resp *proto.FxResp) {
				if req.Op == proto.FxOpen {
					resp.Created, resp.Volatile = tc.created, tc.volatile
				}
			}
			remote.mu.Unlock()
			if got := string(readAllFromNode(t, node)); got != "alpha" {
				t.Fatalf("read = %q", got)
			}
			if _, ok := state.resolved["/meta/a"]; ok {
				t.Fatal("created or volatile open kept retained metadata")
			}
			parent, _ := lookupNode(t, root, "/meta")
			stats := countRemoteOps(remote.mappedRemote, proto.FxStat)
			var out fuse.EntryOut
			if _, errno := parent.Lookup(context.Background(), "a", &out); errno != 0 {
				t.Fatal(errno)
			}
			if got := countRemoteOps(remote.mappedRemote, proto.FxStat); got != stats+1 {
				t.Fatalf("lookup after unretained open = %d stats, want %d", got, stats+1)
			}
		})
	}
}

func TestMetadataCache__LateOpenReplyKeepsNewerMetadata(t *testing.T) {
	for _, tc := range []struct {
		name              string
		created, volatile bool
	}{
		{name: "created", created: true},
		{name: "volatile", volatile: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, remote, state := newContentCacheRoot(t, metadataCachePolicy([]string{"/meta"}, 1<<20, 30*time.Second))
			daemonFile(t, remote.mappedRemote, "/meta/a", []byte("old-bytes-here"), 0o644)
			node, _ := lookupNode(t, root, "/meta/a")
			if _, ok := state.resolved["/meta/a"]; !ok {
				t.Fatal("metadata lookup not retained")
			}
			entered, release := make(chan struct{}), make(chan struct{})
			remote.mu.Lock()
			remote.reply = func(req *proto.FxReq, resp *proto.FxResp) {
				if req.Op != proto.FxOpen {
					return
				}
				close(entered)
				<-release
				resp.Created, resp.Volatile = tc.created, tc.volatile
			}
			remote.mu.Unlock()
			opened := make(chan *handle, 1)
			openErr := make(chan syscall.Errno, 1)
			go func() {
				h, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY))
				if errno != 0 {
					openErr <- errno
					return
				}
				opened <- h.(*handle)
			}()
			<-entered
			if err := os.WriteFile(remote.host("/meta/a"), []byte("new-bytes"), 0o644); err != nil {
				t.Fatal(err)
			}
			state.forgetResolve("/meta/a")
			parent, _ := lookupNode(t, root, "/meta")
			var out fuse.EntryOut
			if _, errno := parent.Lookup(context.Background(), "a", &out); errno != 0 {
				t.Fatal(errno)
			}
			if newer, ok := state.resolved["/meta/a"]; !ok || newer.src.attr.Size != uint64(len("new-bytes")) {
				t.Fatalf("newer metadata not retained: %+v", newer)
			}
			close(release)
			select {
			case errno := <-openErr:
				t.Fatalf("open: %v", errno)
			case h := <-opened:
				h.Release(context.Background())
			}
			held, ok := state.resolved["/meta/a"]
			if !ok || held.src.attr.Size != uint64(len("new-bytes")) {
				t.Fatalf("late open reply replaced newer metadata: %+v", held)
			}
			stats := countRemoteOps(remote.mappedRemote, proto.FxStat)
			out = fuse.EntryOut{}
			if _, errno := parent.Lookup(context.Background(), "a", &out); errno != 0 {
				t.Fatal(errno)
			}
			if got := countRemoteOps(remote.mappedRemote, proto.FxStat); got != stats {
				t.Fatalf("lookup after late open reply = %d stats, want %d", got, stats)
			}
		})
	}
}
