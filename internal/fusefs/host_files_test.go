package fusefs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/hanwen/go-fuse/v2/fuse"
	"golang.org/x/sys/unix"

	"rsbx/internal/proto"
)

// duplicateFile returns an independent descriptor of the same inode and
// refuses a nil file.
func TestDuplicateFile__ReturnsIndependentDescriptorAndRejectsNil(t *testing.T) {
	if _, err := duplicateFile(nil); !errors.Is(err, syscall.EBADF) {
		t.Fatalf("duplicateFile(nil) = %v, want EBADF", err)
	}
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("bytes"), 0o600)
	f, err := os.OpenFile(file, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dup, err := duplicateFile(f)
	if err != nil {
		t.Fatal(err)
	}
	if dup.Fd() == f.Fd() {
		t.Fatal("duplicateFile reused the original descriptor")
	}
	if _, err := dup.WriteAt([]byte("B"), 0); err != nil {
		t.Fatalf("write through duplicate: %v", err)
	}
	buf := make([]byte, 5)
	if _, err := f.ReadAt(buf, 0); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "Bytes" {
		t.Fatalf("original descriptor read %q, want Bytes", buf)
	}
	if err := dup.Close(); err != nil {
		t.Fatal(err)
	}
}

// A hostObject reports its inode, refuses a write open of a symlink, and names
// a descriptor that is already gone.
func TestHostObject__StatsOpensAndClosesItsInode(t *testing.T) {
	var empty hostObject
	if _, err := empty.stat(); !errors.Is(err, syscall.EBADF) {
		t.Fatalf("stat on an empty object = %v, want EBADF", err)
	}
	if _, err := empty.open(uint32(os.O_RDONLY)); !errors.Is(err, syscall.EBADF) {
		t.Fatalf("open on an empty object = %v, want EBADF", err)
	}
	if err := empty.close(); err != nil {
		t.Fatalf("close on an empty object = %v", err)
	}

	dir := t.TempDir()
	covWriteHost(t, dir, "target", []byte("bytes"), 0o600)
	link := filepath.Join(dir, "link")
	if err := os.Symlink("target", link); err != nil {
		t.Fatal(err)
	}
	parent, err := openHostDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	symlink, err := pinHostAt(parent, "link")
	if err != nil {
		t.Fatal(err)
	}
	defer symlink.close()
	if kind(symlink.attr.Mode) != proto.SIFLNK {
		t.Fatalf("pinned mode = %#o, want a symlink", symlink.attr.Mode)
	}
	if _, err := symlink.open(uint32(os.O_RDONLY)); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("open of a pinned symlink = %v, want ELOOP", err)
	}
	attr, err := symlink.stat()
	if err != nil {
		t.Fatal(err)
	}
	if attr.Size != uint64(len("target")) || attr.Mode&proto.SIFLNK != proto.SIFLNK {
		t.Fatalf("symlink stat = %+v", attr)
	}

	parentOnly := &hostObject{parent: parent, attr: proto.Attr{Mode: proto.SIFLNK | 0o777}}
	if attr, err := parentOnly.stat(); err != nil || kind(attr.Mode) != proto.SIFLNK {
		t.Fatalf("fallback stat = %+v, %v", attr, err)
	}

	file, err := pinHostAt(parent, "target")
	if err != nil {
		t.Fatal(err)
	}
	if err := file.close(); err != nil {
		t.Fatalf("close pinned file: %v", err)
	}
	if err := file.close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if file.file != nil {
		t.Fatal("closed hostObject kept its descriptor")
	}
}

// fileModeFromUnix keeps setuid, setgid and sticky above the permission bits,
// where os.FileMode expects them.
func TestFileModeFromUnix__MapsSpecialBits(t *testing.T) {
	cases := []struct {
		word uint32
		want os.FileMode
	}{
		{0o644, 0o644},
		{unix.S_ISUID | 0o755, os.ModeSetuid | 0o755},
		{unix.S_ISGID | 0o2755, os.ModeSetgid | 0o755},
		{unix.S_ISVTX | 0o1777, os.ModeSticky | 0o777},
		{unix.S_ISUID | unix.S_ISGID | unix.S_ISVTX | 0o700, os.ModeSetuid | os.ModeSetgid | os.ModeSticky | 0o700},
	}
	for _, c := range cases {
		if got := fileModeFromUnix(c.word); got != c.want {
			t.Fatalf("fileModeFromUnix(%#o) = %v, want %v", c.word, got, c.want)
		}
	}
}

// The host descriptor helpers refuse a file where a directory is required, a
// missing name, and a symlink when asked not to follow.
func TestHostDirectoryHelpers__RejectWrongTypesAndMissingNames(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("x"), 0o600)
	if _, err := openHostDirectory(file); !errors.Is(err, syscall.ENOTDIR) {
		t.Fatalf("openHostDirectory on a file = %v, want ENOTDIR", err)
	}
	parent, err := openHostDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	if _, err := openHostDirectoryAt(parent, "absent"); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("openHostDirectoryAt of a missing name = %v, want ENOENT", err)
	}
	if _, err := openHostDirectoryAt(parent, "file"); !errors.Is(err, syscall.ENOTDIR) {
		t.Fatalf("openHostDirectoryAt of a file = %v, want ENOTDIR", err)
	}
	if err := os.Symlink(dir, filepath.Join(dir, "dirlink")); err != nil {
		t.Fatal(err)
	}
	// O_DIRECTORY rejects the symlink before O_NOFOLLOW is distinguishable;
	// what matters is that it was never followed.
	if _, err := openHostDirectoryAt(parent, "dirlink"); !errors.Is(err, syscall.ENOTDIR) && !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("openHostDirectoryAt of a symlink = %v, want ENOTDIR or ELOOP", err)
	}
	if _, err := pinHostAt(parent, "absent"); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("pinHostAt of a missing name = %v, want ENOENT", err)
	}

	descriptorPath := hostDescriptorPath(parent)
	if want := "/proc/self/fd/" + strconv.Itoa(int(parent.Fd())); descriptorPath != want {
		t.Fatalf("hostDescriptorPath = %q, want %q", descriptorPath, want)
	}
	if _, err := os.Stat(descriptorPath); err != nil {
		t.Fatalf("descriptor path does not name the open directory: %v", err)
	}
}

// reopenHost refuses a pin whose inode no longer matches the object's identity
// and a pinned descriptor that was closed.
func TestReopenHost__RejectsReplacedIdentityAndClosedPin(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("bytes"), 0o600)
	host, err := openHostAsset(file)
	if err != nil {
		t.Fatal(err)
	}
	defer host.close()
	reopened, err := reopenHost(host, uint32(os.O_RDONLY))
	if err != nil {
		t.Fatalf("reopenHost: %v", err)
	}
	reopened.Close()

	wrong := &hostObject{file: host.file, attr: proto.Attr{Mode: proto.SIFREG, Ino: 1, Dev: 1}}
	if _, err := reopenHost(wrong, uint32(os.O_RDONLY)); !errors.Is(err, syscall.ESTALE) {
		t.Fatalf("reopenHost with a mismatched identity = %v, want ESTALE", err)
	}

	closed, err := openHostAsset(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := reopenHost(closed, uint32(os.O_RDONLY)); err == nil {
		t.Fatal("reopenHost accepted a closed pin")
	}
}

// linkHost, chmodHost and chownHost report a closed object and apply to a live
// one.
func TestLinkChmodAndChownHost__ApplyOrReportClosedObject(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("bytes"), 0o600)
	host, err := openHostAsset(file)
	if err != nil {
		t.Fatal(err)
	}
	defer host.close()
	parent, err := openHostDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()

	closed := &hostObject{attr: proto.Attr{Mode: proto.SIFREG}}
	if err := linkHost(closed, parent, "x"); !errors.Is(err, syscall.EBADF) {
		t.Fatalf("linkHost on a closed object = %v, want EBADF", err)
	}
	if err := chmodHost(closed, 0o600); !errors.Is(err, syscall.EBADF) {
		t.Fatalf("chmodHost on a closed object = %v, want EBADF", err)
	}
	if err := chownHost(closed, 0, 0); !errors.Is(err, syscall.EBADF) {
		t.Fatalf("chownHost on a closed object = %v, want EBADF", err)
	}

	if err := linkHost(host, parent, "hard"); err != nil {
		t.Fatalf("linkHost: %v", err)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(filepath.Join(dir, "hard"), &st); err != nil {
		t.Fatal(err)
	}
	if st.Nlink != 2 {
		t.Fatalf("hard link count = %d, want 2", st.Nlink)
	}
	if err := chmodHost(host, 0o640); err != nil {
		t.Fatalf("chmodHost: %v", err)
	}
	if mode, _, _ := covHostMode(t, file); mode&0o7777 != 0o640 {
		t.Fatalf("chmodHost mode = %#o", mode&0o7777)
	}
	if err := chownHost(host, os.Getuid(), os.Getgid()); err != nil {
		t.Fatalf("chownHost to own ids: %v", err)
	}
}

// chmodDescriptor applies the whole mode word, special bits included.
func TestChmodDescriptor__KeepsSpecialBits(t *testing.T) {
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("x"), 0o600)
	f, err := os.OpenFile(file, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := chmodDescriptor(f, unix.S_ISUID|unix.S_ISGID|0o750); err != nil {
		t.Fatalf("chmodDescriptor: %v", err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(file, &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&0o7777 != 0o6750 {
		t.Fatalf("mode = %#o, want 06750", st.Mode&0o7777)
	}
}

// pinHostDirectoryPath walks components from / without following a symlink and
// refuses relative, escaping and non-directory paths.
func TestPinHostDirectoryPath__WalksComponentsSafely(t *testing.T) {
	if _, err := pinHostDirectoryPath("relative"); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("relative path = %v, want EPERM", err)
	}
	root, err := pinHostDirectoryPath("/")
	if err != nil {
		t.Fatalf("root: %v", err)
	}
	root.Close()
	base := t.TempDir()
	file := covWriteHost(t, base, "file", []byte("x"), 0o600)
	if _, err := pinHostDirectoryPath(filepath.Join(base, "absent")); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("missing path = %v, want ENOENT", err)
	}
	if _, err := pinHostDirectoryPath(file); !errors.Is(err, syscall.ENOTDIR) {
		t.Fatalf("file path = %v, want ENOTDIR", err)
	}
	nested := filepath.Join(base, "a", "b")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	dir, err := pinHostDirectoryPath(nested)
	if err != nil {
		t.Fatalf("nested path: %v", err)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(int(dir.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	if err := dir.Close(); err != nil {
		t.Fatal(err)
	}
	var want syscall.Stat_t
	if err := syscall.Stat(nested, &want); err != nil {
		t.Fatal(err)
	}
	if st.Ino != want.Ino {
		t.Fatalf("pinned inode = %d, want %d", st.Ino, want.Ino)
	}
}

// respErrno keeps the difference between a missing name, a real failure and an
// unusable reply.
func TestRespErrno__MapsEveryReplyKind(t *testing.T) {
	cases := []struct {
		name string
		resp *proto.FxResp
		want syscall.Errno
	}{
		{"nil", nil, syscall.EIO},
		{"errno", &proto.FxResp{Errno: uint32(syscall.EACCES)}, syscall.EACCES},
		{"ok", &proto.FxResp{Kind: proto.KOk}, 0},
		{"stat", &proto.FxResp{Kind: proto.KStat}, 0},
		{"none", &proto.FxResp{Kind: proto.KNone}, syscall.ENOENT},
		{"error text", &proto.FxResp{Kind: proto.KErr, Err: "permission denied"}, syscall.EACCES},
		{"unknown kind", &proto.FxResp{Kind: 200}, syscall.EIO},
	}
	for _, c := range cases {
		if got := respErrno(c.resp); got != c.want {
			t.Fatalf("%s: respErrno = %v, want %v", c.name, got, c.want)
		}
	}
}

// remoteStat rejects every reply that is not a stat, and reports the
// transport's failure.
func TestRemoteStatBadReplies__ReturnConcreteErrno(t *testing.T) {
	if _, _, _, errno := (&Node{lay: &Layout{}}).remoteStat("/x"); errno != syscall.EIO {
		t.Fatalf("remoteStat without a remote = %v, want EIO", errno)
	}
	remote := covDaemon(t)
	cases := []struct {
		name string
		hook func(*proto.FxReq, int) (*proto.FxResp, error, bool)
		want syscall.Errno
	}{
		{"nil reply", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, nil, true }, syscall.EIO},
		{"daemon errno", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return covErr(syscall.EACCES), nil, true }, syscall.EACCES},
		{"wrong kind", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return &proto.FxResp{Kind: proto.KOk}, nil, true }, syscall.EIO},
		{"transport", func(*proto.FxReq, int) (*proto.FxResp, error, bool) { return nil, syscall.EIO, true }, syscall.EIO},
	}
	for _, c := range cases {
		hook := &covHookRemote{mappedRemote: remote}
		hook.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
			if req.Op == proto.FxStat {
				return c.hook(req, nth)
			}
			return nil, nil, false
		}
		root := covRoot(t, &Layout{}, hook)
		if _, _, _, errno := root.remoteStat("/x"); errno != c.want {
			t.Fatalf("%s: remoteStat = %v, want %v", c.name, errno, c.want)
		}
	}
}

// hostMetadata without a path has nothing to resolve.
func TestHostMetadataWithoutPath__ReturnsENOENT(t *testing.T) {
	node := &Node{src: backing{kind: sourceHost}}
	if _, _, errno := node.hostMetadata(); errno != syscall.ENOENT {
		t.Fatalf("hostMetadata without a path = %v, want ENOENT", errno)
	}
}

// A construction error is reported before the mount and Close is idempotent.
func TestNewRootErrorAndClose__ReportConstructionFailure(t *testing.T) {
	root := NewRoot(&Layout{Local: staticLocal{roots: []string{"relative"}}})
	if root.Err() == nil {
		t.Fatal("a relative local root compiled without an error")
	}
	if err := root.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	if err := root.Close(); err != nil {
		t.Fatalf("second Close = %v", err)
	}
}

// ino is stable per path, and remoteIno namespaces daemon identities while
// aliases agree.
func TestInoAndRemoteIno__StableIdentity(t *testing.T) {
	if ino("/a") != ino("/a") || ino("/a") == ino("/b") {
		t.Fatal("ino is not a stable per-path identity")
	}
	a := proto.Attr{Mode: proto.SIFREG, Ino: 9, Dev: 3}
	if remoteIno(a, "/one") != remoteIno(a, "/two") {
		t.Fatal("aliases of one daemon inode got different numbers")
	}
	if remoteIno(a, "/one") == ino("/one") {
		t.Fatal("a daemon inode collided with a structural path number")
	}
}

// A repeated lookup reuses the existing stable child instead of creating a
// second inode.
func TestNewEntryReuse__KeepsExistingStableChild(t *testing.T) {
	dir := t.TempDir()
	covWriteHost(t, dir, "file", []byte("bytes"), 0o600)
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	parent, _ := covLookup(t, root, dir)
	var out fuse.EntryOut
	first, errno := parent.Lookup(context.Background(), "file", &out)
	if errno != 0 {
		t.Fatal(errno)
	}
	parent.AddChild("file", first, true)
	out = fuse.EntryOut{}
	second, errno := parent.Lookup(context.Background(), "file", &out)
	if errno != 0 {
		t.Fatal(errno)
	}
	if first != second {
		t.Fatal("a repeated lookup built a second inode for one stable child")
	}
}

// lookupBacking answers a synthetic child from the node already filed under its
// name, and reports a daemon failure for a union ancestor.
func TestLookupBackingSyntheticChildAndUnionFailure__ResolveCorrectly(t *testing.T) {
	root := covRoot(t, &Layout{Synthetic: []string{"/proc"}}, covDaemon(t))
	proc, _ := covLookup(t, root, "/proc")
	inode, errno := proc.Mkdir(context.Background(), "child", 0o755, &fuse.EntryOut{})
	if errno != 0 {
		t.Fatal(errno)
	}
	proc.AddChild("child", inode, true)
	src, errno := proc.lookupBacking(filepath.Join(proc.currentPath(), "child"))
	if errno != 0 {
		t.Fatalf("lookupBacking of a filed synthetic child: %v", errno)
	}
	if src.kind != sourceSynthetic || kind(src.attr.Mode) != proto.SIFDIR {
		t.Fatalf("filed synthetic source = %+v", src)
	}
	if _, errno := proc.lookupBacking(filepath.Join(proc.currentPath(), "absent")); errno != syscall.ENOENT {
		t.Fatalf("lookupBacking of an unfiled synthetic child = %v, want ENOENT", errno)
	}

	hook := &covHookRemote{mappedRemote: covDaemon(t)}
	hook.hook = func(req *proto.FxReq, nth int) (*proto.FxResp, error, bool) {
		if req.Op == proto.FxStat {
			return covErr(syscall.EACCES), nil, true
		}
		return nil, nil, false
	}
	unionRoot := covRoot(t, &Layout{HostDirs: map[string]bool{"/u": true}}, hook)
	if _, errno := unionRoot.Lookup(context.Background(), "u", &fuse.EntryOut{}); errno != syscall.EACCES {
		t.Fatalf("union lookup with a failing daemon stat = %v, want EACCES", errno)
	}
}

// A host tree whose declared subtree does not exist resolves nothing, and a
// dynamic claim with no local backing never reaches the daemon.
func TestLookupHostResolveErrorAndDynamicClaim__StayLocal(t *testing.T) {
	base := t.TempDir()
	remote := covDaemon(t)
	root := covRoot(t, &Layout{Local: staticLocal{roots: []string{base, filepath.Join(base, "missing-sub")}}}, remote)
	claimed := filepath.Join(base, "missing-sub", "child")
	if _, errno := root.Lookup(context.Background(), trimCov(claimed), &fuse.EntryOut{}); errno != syscall.ENOENT {
		t.Fatalf("lookup below a missing host subtree = %v, want ENOENT", errno)
	}
	if got := len(remote.calls); got != 0 {
		t.Fatalf("a host lookup reached the daemon %d times", got)
	}

	home := filepath.Join(base, "task", "home")
	dynamic := covRoot(t, &Layout{DynamicLocal: []DynamicPattern{{Glob: filepath.Join(base, "*", "home"), Anchor: base}}}, remote)
	before := len(remote.calls)
	if _, errno := dynamic.Lookup(context.Background(), trimCov(home), &fuse.EntryOut{}); errno != syscall.ENOENT {
		t.Fatalf("lookup of a dynamic claim with no backing = %v, want ENOENT", errno)
	}
	if got := len(remote.calls) - before; got != 0 {
		t.Fatalf("a dynamic claim with no backing reached the daemon %d times", got)
	}
	if !dynamic.state.hasTree(home) {
		t.Fatal("the dynamic rule was not installed for a later mkdir")
	}
}

func trimCov(p string) string {
	for len(p) > 0 && p[0] == '/' {
		p = p[1:]
	}
	return p
}

// A host file without the permission an open or a size mutation needs reports
// the kernel's EACCES.
func TestHostWriteWithoutPermission__ReturnsEACCES(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses file permissions")
	}
	dir := t.TempDir()
	file := covWriteHost(t, dir, "file", []byte("bytes"), 0o400)
	if err := os.Chmod(file, 0o400); err != nil {
		t.Fatal(err)
	}
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	node, _ := covLookup(t, root, file)
	if _, _, errno := node.Open(context.Background(), uint32(os.O_RDWR)); errno != syscall.EACCES {
		t.Fatalf("open without read permission = %v, want EACCES", errno)
	}
	in := &fuse.SetAttrIn{}
	in.Valid, in.Size = fuse.FATTR_SIZE, 0
	var out fuse.AttrOut
	if errno := node.Setattr(context.Background(), nil, in, &out); errno != syscall.EACCES {
		t.Fatalf("truncate without write permission = %v, want EACCES", errno)
	}
}

// Fsyncdir reaches the host descriptor for a host directory and reports a
// closed descriptor's failure from the handle form.
func TestFsyncdirHostAndClosedHandle__SyncOrReport(t *testing.T) {
	dir := t.TempDir()
	covWriteHost(t, dir, "file", []byte("x"), 0o600)
	root := covRoot(t, &Layout{Local: fixedLocal(dir)}, covDaemon(t))
	node, _ := covLookup(t, root, dir)
	h, _, errno := node.OpendirHandle(context.Background(), uint32(os.O_RDONLY))
	if errno != 0 {
		t.Fatal(errno)
	}
	if errno := h.(*handle).Fsyncdir(context.Background(), 0); errno != 0 {
		t.Fatalf("fsyncdir of a host directory = %v, want success", errno)
	}
	h.(*handle).Release(context.Background())

	closed, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	if errno := (&Node{}).Fsync(context.Background(), &handle{fd: closed}, 0); errno == 0 {
		t.Fatal("fsync of a closed descriptor reported success")
	}
}
