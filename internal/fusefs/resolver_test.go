package fusefs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"

	"rsbx/internal/fsremote"
	"rsbx/internal/paths"
	"rsbx/internal/proto"
)

func resolverLayout(t *testing.T, writable, excludes, resolvers []string) *Layout {
	t.Helper()
	lay := excludeLayout(t, writable, nil, excludes)
	local := lay.Local.(*paths.Set)
	lay.Local = local.WithResolvers(resolvers)
	lay.ResolverPaths = resolvers
	return lay
}

func resolverFixture(t *testing.T) (base, hosts, resolv string) {
	t.Helper()
	base = t.TempDir()
	etc := filepath.Join(base, "etc")
	mustHostDir(t, etc)
	return base, filepath.Join(etc, "hosts"), filepath.Join(etc, "resolv.conf")
}

func lookupErr(t *testing.T, root *Node, p string) syscall.Errno {
	t.Helper()
	_, _, errno := lookupChild(t, root, p)
	return errno
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	mustHostDir(t, filepath.Dir(link))
	if err := os.Remove(link); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func TestResolverFiles__LocalReadOnlyByDefaultAndRemoteWhenExcluded(t *testing.T) {
	base, hosts, resolv := resolverFixture(t)
	_ = base
	mustHostFile(t, hosts, "client-host\n", 0o600)
	mustHostFile(t, resolv, "nameserver 127.0.0.1\n", 0o640)
	lay := resolverLayout(t, nil, nil, []string{hosts, resolv})
	root, remote := sourceRoot(t, lay)
	daemonFile(t, remote, hosts, []byte("remote-host\n"), 0o644)
	daemonFile(t, remote, resolv, []byte("nameserver 192.0.2.53\n"), 0o644)

	for _, tc := range []struct {
		path string
		body string
		mode uint32
	}{
		{hosts, "client-host\n", 0o600},
		{resolv, "nameserver 127.0.0.1\n", 0o640},
	} {
		node, out := lookupNode(t, root, tc.path)
		requireBacking(t, node, tc.path, sourceResolver, true)
		if out.EntryValid != 0 || out.AttrValid != 0 {
			t.Fatalf("%s: resolver lookup carries cache timeouts entry=%d attr=%d", tc.path, out.EntryValid, out.AttrValid)
		}
		if out.Attr.Mode != uint32(proto.SIFREG|tc.mode) || out.Attr.Size != uint64(len(tc.body)) {
			t.Fatalf("%s: attr mode=%o size=%d, want mode=%o size=%d", tc.path, out.Attr.Mode, out.Attr.Size, proto.SIFREG|tc.mode, len(tc.body))
		}
		if got := string(readNode(t, node)); got != tc.body {
			t.Fatalf("%s: read %q, want %q", tc.path, got, tc.body)
		}
		if _, errno := node.Readlink(context.Background()); errno != syscall.EINVAL {
			t.Fatalf("%s: readlink errno=%v, want EINVAL", tc.path, errno)
		}
		var attr fuse.AttrOut
		if errno := node.Getattr(context.Background(), nil, &attr); errno != 0 {
			t.Fatalf("%s: getattr: %v", tc.path, errno)
		}
		if attr.Attr.Mode != uint32(proto.SIFREG|tc.mode) || attr.Attr.Size != uint64(len(tc.body)) {
			t.Fatalf("%s: getattr mode=%o size=%d", tc.path, attr.Attr.Mode, attr.Attr.Size)
		}
	}

	node, _ := lookupNode(t, root, hosts)
	for _, flags := range []uint32{uint32(os.O_WRONLY), uint32(os.O_RDWR), uint32(os.O_RDONLY | os.O_TRUNC)} {
		if _, _, errno := node.Open(context.Background(), flags); errno != syscall.EROFS {
			t.Fatalf("open flags %#x: errno=%v, want EROFS", flags, errno)
		}
	}
	h, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatalf("read-only open: %v", errno)
	}
	if _, errno := node.Write(context.Background(), h, []byte("changed"), 0); errno != syscall.EROFS {
		t.Fatalf("write on resolver handle: %v", errno)
	}
	h.(*handle).Release(context.Background())
	in := &fuse.SetAttrIn{SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_SIZE, Size: 0}}
	if errno := node.Setattr(context.Background(), nil, in, &fuse.AttrOut{}); errno != syscall.EROFS {
		t.Fatalf("setattr on resolver: %v", errno)
	}
	if _, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY|syscall.O_DIRECTORY)); errno != syscall.ENOTDIR {
		t.Fatalf("open resolver as directory: %v", errno)
	}
	if got := string(readFile(t, hosts)); got != "client-host\n" {
		t.Fatalf("client resolver changed to %q", got)
	}
	if got := string(readFile(t, remote.host(hosts))); got != "remote-host\n" {
		t.Fatalf("remote resolver changed to %q", got)
	}

	layEx := resolverLayout(t, nil, []string{hosts}, []string{hosts, resolv})
	rootEx, remoteEx := sourceRoot(t, layEx)
	daemonFile(t, remoteEx, hosts, []byte("remote-host\n"), 0o644)
	daemonFile(t, remoteEx, resolv, []byte("nameserver 192.0.2.53\n"), 0o644)
	hostNode, _ := lookupNode(t, rootEx, hosts)
	requireBacking(t, hostNode, hosts, sourceRemote, false)
	if got := string(readNode(t, hostNode)); got != "remote-host\n" {
		t.Fatalf("excluded hosts read %q", got)
	}
	resolvNode, _ := lookupNode(t, rootEx, resolv)
	requireBacking(t, resolvNode, resolv, sourceResolver, true)
	if got := string(readNode(t, resolvNode)); got != "nameserver 127.0.0.1\n" {
		t.Fatalf("resolver with sibling exclusion read %q", got)
	}
	etcNode, _ := lookupNode(t, rootEx, filepath.Dir(hosts))
	requireListed(t, etcNode, "hosts", "resolv.conf")
	requireListedMode(t, etcNode, "hosts", uint32(proto.SIFREG|0o644))
	requireListedMode(t, etcNode, "resolv.conf", uint32(proto.SIFREG|0o640))

	layOff := excludeLayout(t, nil, nil, nil)
	rootOff, remoteOff := sourceRoot(t, layOff)
	daemonFile(t, remoteOff, hosts, []byte("remote-host\n"), 0o644)
	offNode, _ := lookupNode(t, rootOff, hosts)
	requireBacking(t, offNode, hosts, sourceRemote, false)
	if got := string(readNode(t, offNode)); got != "remote-host\n" {
		t.Fatalf("disabled resolver read %q", got)
	}
}

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestResolverFiles__HybridDirectoryKeepsRemoteEntriesAndOwnership(t *testing.T) {
	base, hosts, resolv := resolverFixture(t)
	etc := filepath.Dir(hosts)
	clientOnly := filepath.Join(etc, "local-only")
	mustHostFile(t, hosts, "client-host\n", 0o600)
	mustHostFile(t, resolv, "client-resolv\n", 0o640)
	mustHostFile(t, clientOnly, "private-client-entry\n", 0o600)
	lay := resolverLayout(t, nil, nil, []string{hosts, resolv})
	root, remote := sourceRoot(t, lay)
	passwd := filepath.Join(etc, "passwd")
	daemonFile(t, remote, passwd, []byte("remote-passwd\n"), 0o644)
	daemonFile(t, remote, hosts, []byte("remote-host\n"), 0o644)
	daemonFile(t, remote, resolv, []byte("remote-resolv\n"), 0o644)

	etcNode, _ := lookupNode(t, root, etc)
	requireBacking(t, etcNode, etc, sourceUnion, true)
	requireListed(t, etcNode, "hosts", "passwd", "resolv.conf")
	if listedNames(t, etcNode)["local-only"] {
		t.Fatal("remote /etc listing exposed the client's undeclared entry")
	}
	requireListedMode(t, etcNode, "hosts", uint32(proto.SIFREG|0o600))
	requireListedMode(t, etcNode, "resolv.conf", uint32(proto.SIFREG|0o640))
	requireListedMode(t, etcNode, "passwd", uint32(proto.SIFREG|0o644))

	if err := os.Remove(resolv); err != nil {
		t.Fatal(err)
	}
	requireListed(t, etcNode, "hosts", "passwd")
	if errno := lookupErr(t, root, resolv); errno != syscall.ENOENT {
		t.Fatalf("removed client resolver lookup: %v, want ENOENT", errno)
	}
	mustHostFile(t, resolv, "restored-resolv\n", 0o600)
	restored, _ := lookupNode(t, root, resolv)
	requireBacking(t, restored, resolv, sourceResolver, true)
	if got := string(readNode(t, restored)); got != "restored-resolv\n" {
		t.Fatalf("restored resolver read %q", got)
	}

	layEx := resolverLayout(t, nil, []string{hosts}, []string{hosts, resolv})
	rootEx, remoteEx := sourceRoot(t, layEx)
	daemonFile(t, remoteEx, passwd, []byte("remote-passwd\n"), 0o644)
	daemonFile(t, remoteEx, hosts, []byte("remote-host\n"), 0o644)
	daemonFile(t, remoteEx, resolv, []byte("remote-resolv\n"), 0o644)
	etcEx, _ := lookupNode(t, rootEx, etc)
	requireListed(t, etcEx, "hosts", "passwd", "resolv.conf")
	requireListedMode(t, etcEx, "hosts", uint32(proto.SIFREG|0o644))
	requireListedMode(t, etcEx, "resolv.conf", uint32(proto.SIFREG|0o600))
	hostEx, _ := lookupNode(t, rootEx, hosts)
	requireBacking(t, hostEx, hosts, sourceRemote, false)
	if got := string(readNode(t, hostEx)); got != "remote-host\n" {
		t.Fatalf("excluded hosts read %q", got)
	}
	resolvEx, _ := lookupNode(t, rootEx, resolv)
	requireBacking(t, resolvEx, resolv, sourceResolver, true)
	if got := string(readNode(t, resolvEx)); got != "restored-resolv\n" {
		t.Fatalf("client resolver read %q", got)
	}

	parent, _ := lookupNode(t, rootEx, filepath.Dir(etc))
	if errno := parent.Rmdir(context.Background(), filepath.Base(etc)); errno != syscall.EROFS {
		t.Fatalf("rmdir structural resolver ancestor: %v, want EROFS", errno)
	}
	if errno := parent.Rename(context.Background(), filepath.Base(etc), parent.EmbeddedInode(), "etc-moved", 0); errno != syscall.EXDEV {
		t.Fatalf("rename structural resolver ancestor across sources: %v, want EXDEV", errno)
	}
	_ = base
}

func TestResolverFiles__ClientSymlinkChainPresentationAndTargetUpdates(t *testing.T) {
	base, _, resolv := resolverFixture(t)
	stub := filepath.Join(base, "run", "systemd", "resolve", "stub-resolv.conf")
	const first = "nameserver 169.254.1.1\n"
	mustHostFile(t, stub, first, 0o644)
	mustSymlink(t, stub, resolv)
	lay := resolverLayout(t, nil, []string{stub}, []string{resolv})
	root, remote := sourceRoot(t, lay)
	etc := filepath.Dir(resolv)
	daemonFile(t, remote, resolv, []byte("remote-resolv\n"), 0o644)
	daemonFile(t, remote, filepath.Join(etc, "passwd"), []byte("remote-passwd\n"), 0o644)

	node, out := lookupNode(t, root, resolv)
	requireBacking(t, node, resolv, sourceResolver, true)
	if out.Attr.Mode != uint32(proto.SIFREG|0o644) || out.Attr.Size != uint64(len(first)) {
		t.Fatalf("symlink resolver attr mode=%o size=%d", out.Attr.Mode, out.Attr.Size)
	}
	if out.EntryValid != 0 || out.AttrValid != 0 {
		t.Fatalf("symlink resolver lookup carries cache timeouts entry=%d attr=%d", out.EntryValid, out.AttrValid)
	}
	if got := string(readNode(t, node)); got != first {
		t.Fatalf("symlink resolver read %q, want %q", got, first)
	}
	if _, errno := node.Readlink(context.Background()); errno != syscall.EINVAL {
		t.Fatalf("readlink on resolver symlink entry: %v, want EINVAL", errno)
	}
	var attr fuse.AttrOut
	if errno := node.Getattr(context.Background(), nil, &attr); errno != 0 {
		t.Fatalf("getattr symlink resolver: %v", errno)
	}
	if attr.Attr.Mode != uint32(proto.SIFREG|0o644) || attr.Attr.Size != uint64(len(first)) {
		t.Fatalf("getattr symlink resolver mode=%o size=%d", attr.Attr.Mode, attr.Attr.Size)
	}
	etcNode, _ := lookupNode(t, root, etc)
	requireListed(t, etcNode, "passwd", "resolv.conf")
	requireListedMode(t, etcNode, "resolv.conf", uint32(proto.SIFREG|0o644))

	h, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatalf("open symlink resolver: %v", errno)
	}
	defer h.(*handle).Release(context.Background())
	if got := string(readHandle(t, node, h)); got != first {
		t.Fatalf("open handle read %q", got)
	}

	const second = "nameserver 192.0.2.2\n"
	replacement := stub + ".next"
	if err := os.WriteFile(replacement, []byte(second), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, stub); err != nil {
		t.Fatal(err)
	}
	if got := string(readHandle(t, node, h)); got != first {
		t.Fatalf("existing handle changed after target replacement: %q", got)
	}
	updated, outUpdated, errno := lookupChild(t, root, resolv)
	if errno != 0 {
		t.Fatalf("lookup updated target: %v", errno)
	}
	if outUpdated.Attr.Mode != uint32(proto.SIFREG|0o600) {
		t.Fatalf("updated target mode=%o", outUpdated.Attr.Mode)
	}
	if got := string(readNode(t, updated)); got != second {
		t.Fatalf("new lookup did not observe target replacement: %q", got)
	}
	requireListedMode(t, etcNode, "resolv.conf", uint32(proto.SIFREG|0o600))

	relTarget := filepath.Join(base, "run", "rel-conf")
	const third = "nameserver 192.0.2.3\n"
	mustHostFile(t, relTarget, third, 0o640)
	mustSymlink(t, "../run/rel-conf", resolv)
	relNode, outRel, errno := lookupChild(t, root, resolv)
	if errno != 0 {
		t.Fatalf("lookup relative symlink: %v", errno)
	}
	if outRel.Attr.Mode != uint32(proto.SIFREG|0o640) {
		t.Fatalf("relative symlink target mode=%o", outRel.Attr.Mode)
	}
	if got := string(readNode(t, relNode)); got != third {
		t.Fatalf("relative symlink read %q", got)
	}
	if got := string(readHandle(t, node, h)); got != first {
		t.Fatalf("existing handle changed after symlink replacement: %q", got)
	}
	if got := string(readFile(t, remote.host(resolv))); got != "remote-resolv\n" {
		t.Fatalf("remote resolver changed to %q", got)
	}
}

func TestResolverFiles__AbnormalClientEntriesAreHiddenWithoutRemoteFallback(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("skipping permission-based anomaly checks as root")
	}
	t.Run("dangling-link", func(t *testing.T) {
		base, hosts, resolv := resolverFixture(t)
		mustHostFile(t, hosts, "client-host\n", 0o600)
		mustSymlink(t, filepath.Join(base, "missing-target"), resolv)
		lay := resolverLayout(t, nil, nil, []string{hosts, resolv})
		root, remote := sourceRoot(t, lay)
		daemonFile(t, remote, hosts, []byte("remote-host\n"), 0o644)
		daemonFile(t, remote, resolv, []byte("remote-resolv\n"), 0o644)
		etcNode, _ := lookupNode(t, root, filepath.Dir(hosts))
		requireListed(t, etcNode, "hosts")
		if errno := lookupErr(t, root, resolv); errno != syscall.ENOENT {
			t.Fatalf("dangling resolver lookup: %v, want ENOENT", errno)
		}
	})

	t.Run("unreadable-target", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses permission checks")
		}
		base, hosts, resolv := resolverFixture(t)
		mustHostFile(t, hosts, "client-host\n", 0o600)
		target := filepath.Join(base, "run", "stub")
		mustHostFile(t, target, "client-stub\n", 0o644)
		if err := os.Chmod(target, 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(target, 0o644)
		mustSymlink(t, target, resolv)
		lay := resolverLayout(t, nil, nil, []string{hosts, resolv})
		root, remote := sourceRoot(t, lay)
		daemonFile(t, remote, hosts, []byte("remote-host\n"), 0o644)
		daemonFile(t, remote, resolv, []byte("remote-resolv\n"), 0o644)
		node, out, errno := lookupChild(t, root, resolv)
		if errno != 0 {
			t.Fatalf("lookup unreadable target: %v", errno)
		}
		if out.Attr.Mode != uint32(proto.SIFREG) {
			t.Fatalf("unreadable target mode=%o, want regular with no permissions", out.Attr.Mode)
		}
		etcNode, _ := lookupNode(t, root, filepath.Dir(hosts))
		requireListed(t, etcNode, "hosts", "resolv.conf")
		requireListedMode(t, etcNode, "resolv.conf", uint32(proto.SIFREG))
		if _, _, errno := node.Open(context.Background(), uint32(os.O_RDONLY)); errno != syscall.EACCES {
			t.Fatalf("open unreadable target: %v, want EACCES", errno)
		}
	})

	t.Run("nontraversable-intermediate", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses permission checks")
		}
		base, hosts, resolv := resolverFixture(t)
		mustHostFile(t, hosts, "client-host\n", 0o600)
		blocked := filepath.Join(base, "blocked")
		target := filepath.Join(blocked, "stub")
		mustHostFile(t, target, "client-stub\n", 0o644)
		if err := os.Chmod(blocked, 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(blocked, 0o755)
		mustSymlink(t, target, resolv)
		lay := resolverLayout(t, nil, nil, []string{hosts, resolv})
		root, remote := sourceRoot(t, lay)
		daemonFile(t, remote, hosts, []byte("remote-host\n"), 0o644)
		daemonFile(t, remote, resolv, []byte("remote-resolv\n"), 0o644)
		etcNode, _ := lookupNode(t, root, filepath.Dir(hosts))
		requireListed(t, etcNode, "hosts")
		if errno := lookupErr(t, root, resolv); errno != syscall.EACCES {
			t.Fatalf("nontraversable resolver lookup: %v, want EACCES", errno)
		}
	})

	t.Run("symlink-loop", func(t *testing.T) {
		_, hosts, resolv := resolverFixture(t)
		mustHostFile(t, hosts, "client-host\n", 0o600)
		mustSymlink(t, "resolv.conf", resolv)
		lay := resolverLayout(t, nil, nil, []string{hosts, resolv})
		root, remote := sourceRoot(t, lay)
		daemonFile(t, remote, hosts, []byte("remote-host\n"), 0o644)
		daemonFile(t, remote, resolv, []byte("remote-resolv\n"), 0o644)
		etcNode, _ := lookupNode(t, root, filepath.Dir(hosts))
		requireListed(t, etcNode, "hosts")
		if errno := lookupErr(t, root, resolv); errno != syscall.ELOOP {
			t.Fatalf("symlink loop resolver lookup: %v, want ELOOP", errno)
		}
	})
}

type downRemote struct {
	*mappedRemote
	down bool
}

func (r *downRemote) Do(req *proto.FxReq) (*proto.FxResp, error) {
	if r.down {
		return nil, errDaemonDown
	}
	return r.mappedRemote.Do(req)
}

func (r *downRemote) ReadFile(p string) ([]byte, proto.Attr, error) {
	if r.down {
		return nil, proto.Attr{}, errDaemonDown
	}
	return r.mappedRemote.ReadFile(p)
}

func (r *downRemote) WriteFile(p string, data []byte) error {
	if r.down {
		return errDaemonDown
	}
	return r.mappedRemote.WriteFile(p, data)
}

func TestResolverFiles__MissingUnreadableAndDisconnectedSourcesFailExplicitly(t *testing.T) {
	base, hosts, resolv := resolverFixture(t)
	_ = base
	lay := resolverLayout(t, nil, nil, []string{hosts, resolv})
	root, remote := sourceRoot(t, lay)
	daemonFile(t, remote, hosts, []byte("remote-host\n"), 0o644)
	daemonFile(t, remote, resolv, []byte("remote-resolv\n"), 0o644)

	if errno := lookupErr(t, root, hosts); errno != syscall.ENOENT {
		t.Fatalf("missing local resolver lookup: %v, want ENOENT", errno)
	}
	if _, _, errno := root.Open(context.Background(), uint32(os.O_RDONLY)); errno != syscall.EISDIR {
		t.Fatalf("open root as file: %v", errno)
	}
	etcNode, _ := lookupNode(t, root, filepath.Dir(hosts))
	requireListed(t, etcNode)

	mustHostFile(t, hosts, "client-host\n", 0o600)
	node, _ := lookupNode(t, root, hosts)
	if got := string(readNode(t, node)); got != "client-host\n" {
		t.Fatalf("restored missing resolver read %q", got)
	}
	if os.Geteuid() != 0 {
		if err := os.Chmod(hosts, 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(hosts, 0o600)
		locked, out, errno := lookupChild(t, root, hosts)
		if errno != 0 {
			t.Fatalf("lookup unreadable plain resolver: %v", errno)
		}
		if out.Attr.Mode != uint32(proto.SIFREG) {
			t.Fatalf("unreadable plain resolver mode=%o", out.Attr.Mode)
		}
		if _, _, errno := locked.Open(context.Background(), uint32(os.O_RDONLY)); errno != syscall.EACCES {
			t.Fatalf("open unreadable plain resolver: %v, want EACCES", errno)
		}
		if err := os.Chmod(hosts, 0o600); err != nil {
			t.Fatal(err)
		}
		recovered, _ := lookupNode(t, root, hosts)
		if got := string(readNode(t, recovered)); got != "client-host\n" {
			t.Fatalf("recovered resolver read %q", got)
		}
	}

	layDown := resolverLayout(t, nil, []string{hosts}, []string{hosts, resolv})
	mapped := &mappedRemote{server: fsremote.NewServer(), root: t.TempDir()}
	down := &downRemote{mappedRemote: mapped}
	layDown.Remote = down
	rootDown := NewRoot(layDown)
	if err := rootDown.Err(); err != nil {
		rootDown.Close()
		mapped.server.Close()
		t.Fatal(err)
	}
	fs.NewNodeFS(rootDown, &fs.Options{})
	t.Cleanup(func() { rootDown.Close(); mapped.server.Close() })
	daemonFile(t, mapped, hosts, []byte("remote-host\n"), 0o644)
	parent, _ := lookupNode(t, rootDown, filepath.Dir(hosts))
	down.down = true
	var out fuse.EntryOut
	if _, errno := parent.Lookup(context.Background(), filepath.Base(hosts), &out); errno != syscall.EIO {
		t.Fatalf("disconnected remote resolver lookup: %v, want EIO", errno)
	}
	if got := string(readFile(t, hosts)); got != "client-host\n" {
		t.Fatalf("disconnected remote resolver fell back to client content %q", got)
	}
}

func TestResolverFiles__LocalEtcTreeCompetesWithExclusionsAndStructuralBoundary(t *testing.T) {
	base, hosts, resolv := resolverFixture(t)
	_ = base
	etc := filepath.Dir(hosts)
	passwd := filepath.Join(etc, "passwd")
	mustHostFile(t, passwd, "client-passwd\n", 0o600)
	mustHostFile(t, hosts, "client-host\n", 0o600)
	mustHostFile(t, resolv, "client-resolv\n", 0o640)

	lay := resolverLayout(t, []string{etc}, []string{hosts}, []string{hosts, resolv})
	root, remote := sourceRoot(t, lay)
	daemonFile(t, remote, hosts, []byte("remote-host\n"), 0o644)
	daemonFile(t, remote, resolv, []byte("remote-resolv\n"), 0o644)
	etcNode, _ := lookupNode(t, root, etc)
	requireBacking(t, etcNode, etc, sourceHost, false)
	requireListed(t, etcNode, "hosts", "passwd", "resolv.conf")
	requireListedMode(t, etcNode, "hosts", uint32(proto.SIFREG|0o644))
	requireListedMode(t, etcNode, "passwd", proto.SIFREG)
	requireListedMode(t, etcNode, "resolv.conf", uint32(proto.SIFREG|0o640))
	passwdNode, _ := lookupNode(t, root, passwd)
	requireBacking(t, passwdNode, passwd, sourceHost, false)
	hostNode, _ := lookupNode(t, root, hosts)
	requireBacking(t, hostNode, hosts, sourceRemote, false)
	resolvNode, _ := lookupNode(t, root, resolv)
	requireBacking(t, resolvNode, resolv, sourceResolver, true)
	parent, _ := lookupNode(t, root, filepath.Dir(etc))
	if errno := parent.Rmdir(context.Background(), filepath.Base(etc)); errno != syscall.EROFS {
		t.Fatalf("rmdir local /etc holding resolver boundary: %v, want EROFS", errno)
	}

	layReinclude := resolverLayout(t, []string{etc}, []string{etc}, []string{hosts, resolv})
	rootRe, remoteRe := sourceRoot(t, layReinclude)
	daemonFile(t, remoteRe, passwd, []byte("remote-passwd\n"), 0o644)
	daemonFile(t, remoteRe, hosts, []byte("remote-host\n"), 0o644)
	daemonFile(t, remoteRe, resolv, []byte("remote-resolv\n"), 0o644)
	etcRe, _ := lookupNode(t, rootRe, etc)
	requireBacking(t, etcRe, etc, sourceUnion, true)
	requireListed(t, etcRe, "hosts", "passwd", "resolv.conf")
	requireListedMode(t, etcRe, "passwd", uint32(proto.SIFREG|0o644))
	requireListedMode(t, etcRe, "hosts", uint32(proto.SIFREG|0o600))
	requireListedMode(t, etcRe, "resolv.conf", uint32(proto.SIFREG|0o640))
	passwdRe, _ := lookupNode(t, rootRe, passwd)
	requireBacking(t, passwdRe, passwd, sourceRemote, false)
	if got := string(readNode(t, passwdRe)); got != "remote-passwd\n" {
		t.Fatalf("excluded local /etc leaked its undeclared entry: %q", got)
	}
	for _, p := range []string{hosts, resolv} {
		node, _ := lookupNode(t, rootRe, p)
		requireBacking(t, node, p, sourceResolver, true)
	}
}
