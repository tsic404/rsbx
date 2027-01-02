// Package fusefs is the sandbox root filesystem.
//
// Daemon files remain daemon bytes, including executable projects and shared
// objects. The only host exceptions are exact allowed programs, their compiled
// runtime assets, and explicitly configured local trees. Execution routing is
// independent of this filesystem; reading a program never substitutes a helper.
package fusefs

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
	"golang.org/x/sys/unix"

	"rsbx/internal/lockrange"
	"rsbx/internal/proto"
	"rsbx/internal/syserrno"
)

// LocalPaths is the path policy the filesystem consults. It is an interface so
// the filesystem can be tested without the policy package.
type LocalPaths interface {
	IsLocal(p string) bool
	Writable(p string) bool
	Roots() []string
}

// Remote answers filesystem requests against the daemon tree. Handle-based
// production opens always carry a real daemon descriptor; ReadFile and
// WriteFile are whole-file conveniences built on those handles.
type Remote interface {
	Do(req *proto.FxReq) (*proto.FxResp, error)
	ReadFile(p string) ([]byte, proto.Attr, error)
	WriteFile(p string, data []byte) error
}

// connectionLoss is implemented by a Remote that can report a lost connection.
// The view drops every retained result when it fires, so a disconnected daemon
// produces an explicit failure instead of an answer obtained before it died.
type connectionLoss interface {
	OnLost(func())
}

// connectionState is implemented by a Remote that can report whether its
// daemon connection is currently live. The view checks it before answering a
// capacity query from a retained result so a lost connection wins over a hit.
type connectionState interface {
	Connected() bool
}

// sessionForget is implemented by a Remote that can name the paths one of this
// session's commands changed. The view drops exactly those results.
type sessionForget interface {
	OnForget(func([]string))
}

// Layout describes which sandbox paths come from where.
type Layout struct {
	Remote Remote
	// Local contains explicit writable or read-only host configuration trees.
	Local LocalPaths
	// ResolverPaths are implicit read-only resolver files (/etc/hosts and
	// /etc/resolv.conf). Unlike Local trees they are single files whose client
	// symlink chain is followed at access time.
	ResolverPaths []string
	// GlobRoots names the local prefixes a configured glob selected rather
	// than a literal entry. Only these may be addressed by name after the
	// session starts; a literal root keeps the inode it was validated against
	// even when a glob also covers it.
	GlobRoots []string
	// DynamicLocal are glob patterns that may match a directory created after
	// the mount exists. They are evaluated against the written path only; a
	// match makes that directory a local tree, the same as if it had existed
	// when the session started.
	DynamicLocal []DynamicPattern
	// ExcludePatterns are local.exclude_paths rules: paths the daemon answers
	// even though a local tree covers them. A glob is matched against the
	// path and each ancestor, the same way dynamic local patterns are.
	ExcludePatterns []ExcludePattern
	// DisableDynamicRefresh keeps dynamic globs from being re-evaluated at
	// runtime. Tests use it to prove a case depends on the refresh path rather
	// than on startup state.
	DisableDynamicRefresh bool
	// ExecPaths enumerates exact host executable assets, including aliases.
	ExecPaths []string
	// RuntimePaths enumerates concrete read-only loader/interpreter/library files.
	RuntimePaths []string
	// LocalExec confirms exact executable assets while the layout is compiled.
	LocalExec func(hostPath string) bool
	// Synthetic lists paths that exist only as mount points (the launcher
	// creates them), e.g. "/proc", "/dev", "/tmp".
	Synthetic []string
	// SyntheticFiles are mount points that are files, e.g. the guard binary.
	SyntheticFiles []string
	// HostDirs supplies structural union directories, never host listings.
	HostDirs map[string]bool
	// SystemLinks supplies explicit structural sandbox links when needed.
	SystemLinks map[string]string
	// RemoteCache enables the ADR-010 option D session content cache when it
	// names at least one target. A nil or empty policy leaves caching off.
	RemoteCache *RemoteCachePolicy
	// Warn reports runtime diagnostics that do not fail the session, such as
	// a glob that matched a non-directory after the mount.
	Warn func(string)
}

// DynamicPattern is a glob rule evaluated at lookup time for paths that do
// not already resolve to a local tree. AnchorResolved, when present, is the
// already-validated local anchor boundary; workers must pin from it rather than
// re-resolving the configured anchor against a path that may have moved.
type DynamicPattern struct {
	Glob           string
	Anchor         string
	AnchorResolved string
	ReadOnly       bool
}

// ExcludePattern is one local.exclude_paths entry. Literal entries match their
// exact path; glob entries are matched component by component.
type ExcludePattern struct {
	Path           string
	Glob           bool
	Anchor         string
	AnchorResolved string
}

type Node struct {
	fs.Inode
	lay   *Layout
	state *mountState
	mu    sync.RWMutex
	path  string
	src   backing
}

// EntryRetention is how long the view may answer a resolution, an attribute set
// or a directory listing without asking the daemon again, measured from the
// moment that result was obtained.
//
// The window is granted per name, not per tree. A name this session established
// is never retained: the session may delete or rename it next, and the next
// query has to show that. The daemon answers which names those are, because it
// executes the session's own mkdir, unlink and rename; the view cannot infer it
// from a tree's write permission.
//
// Remote results are retained by the view itself, not by the kernel: the kernel
// cannot be told to drop a cached entry when the daemon disconnects, and C-19
// requires an explicit failure instead of a retained answer during an outage.
// Local host trees keep their answers in the kernel, where no daemon is
// involved.
const EntryRetention = time.Second

// StatfsRetention is the C-29 window for a successful remote capacity result.
// It is independent of the C-19 metadata window: local capacity is never
// retained, and a remote hit is never extended.
const StatfsRetention = time.Second

var _ = (fs.NodeLookuper)((*Node)(nil))
var _ = (fs.NodeReaddirer)((*Node)(nil))
var _ = (fs.NodeGetattrer)((*Node)(nil))
var _ = (fs.NodeOpener)((*Node)(nil))
var _ = (fs.NodeReader)((*Node)(nil))
var _ = (fs.NodeWriter)((*Node)(nil))
var _ = (fs.NodeReadlinker)((*Node)(nil))
var _ = (fs.NodeCreater)((*Node)(nil))
var _ = (fs.NodeMkdirer)((*Node)(nil))
var _ = (fs.NodeUnlinker)((*Node)(nil))
var _ = (fs.NodeRenamer)((*Node)(nil))
var _ = (fs.NodeLinker)((*Node)(nil))
var _ = (fs.NodeSymlinker)((*Node)(nil))
var _ = (fs.NodeRmdirer)((*Node)(nil))
var _ = (fs.NodeGetlker)((*Node)(nil))
var _ = (fs.NodeSetlker)((*Node)(nil))
var _ = (fs.NodeSetlkwer)((*Node)(nil))
var _ = (fs.NodeSetattrer)((*Node)(nil))
var _ = (fs.FileFlusher)((*handle)(nil))
var _ = (fs.FileFsyncer)((*handle)(nil))
var _ = (fs.NodeFsyncer)((*Node)(nil))
var _ = (fs.NodeStatfser)((*Node)(nil))

// NewRoot compiles rooted host mappings for one mount. Call Err before mounting,
// and Close after unmounting to release every descriptor the layout owns.
func NewRoot(l *Layout) *Node {
	layout := *l
	state := newMountState(&layout)
	if notifier, ok := layout.Remote.(connectionLoss); ok {
		notifier.OnLost(state.connectionLost)
	}
	if notifier, ok := layout.Remote.(sessionForget); ok {
		notifier.OnForget(state.forgetNames)
	}
	if watcher, ok := layout.Remote.(sessionWatch); ok {
		if layout.RemoteCache != nil {
			var targets []string
			targets = append(targets, layout.RemoteCache.Targets...)
			targets = append(targets, layout.RemoteCache.MetadataTargets...)
			if len(targets) > 0 {
				watcher.SetWatchTargets(targets)
			}
		}
		watcher.OnWatch(state.watchInvalidated)
		watcher.OnWatchFailure(state.watchBroken)
	}
	return &Node{lay: &layout, state: state, path: "/", src: backing{kind: sourceUnion, attr: proto.Attr{Mode: proto.SIFDIR | 0o555}, readOnly: true}}
}

func (n *Node) Err() error { return n.state.err }

func (n *Node) Close() error { return n.state.close() }

func (n *Node) currentPath() string {
	n.mu.RLock()
	p := n.path
	n.mu.RUnlock()
	if p == "/" {
		return p
	}
	if _, parent := n.Parent(); parent != nil {
		return path.Join("/", n.Inode.Path(nil))
	}
	return p
}

// kind extracts the file type bits. Comparing whole words matters: a regular
// file mode still has bits in common with every other type constant.
func kind(mode uint32) uint32 { return mode & 0o170000 }

// attrOfRemote preserves the backend's complete attribute set, including inode
// identity, nanosecond timestamps and the zero link count of an unlinked fd.
func attrOfRemote(a proto.Attr, ino uint64) fuse.Attr {
	out := attrOf(a.Mode, a.Size, ino)
	// All three timestamps come from the daemon's stat, at nanosecond
	// precision. Substituting mtime for atime reports a timestamp the file
	// does not have, which breaks futimens/UTIME_OMIT and any tool that
	// compares them.
	if a.Mtime > 0 {
		out.Mtime = uint64(a.Mtime)
		out.Mtimensec = a.MtimeNsec
	}
	if a.Ctime > 0 {
		out.Ctime = uint64(a.Ctime)
		out.Ctimensec = a.CtimeNsec
	}
	if a.Atime > 0 {
		out.Atime = uint64(a.Atime)
		out.Atimensec = a.AtimeNsec
	}
	out.Uid, out.Gid = a.UID, a.GID
	if a.Ino != 0 || a.Nlink != 0 {
		out.Nlink = a.Nlink
	}
	return out
}

func attrOf(mode uint32, size uint64, ino uint64) fuse.Attr {
	a := fuse.Attr{Mode: mode, Ino: ino, Nlink: 1, Blksize: 4096}
	switch kind(mode) {
	case proto.SIFDIR:
		a.Size = 0
		a.Nlink = 2
	case proto.SIFLNK:
		a.Size = size
		a.Nlink = 1
	default:
		a.Size = size
		a.Nlink = 1
		a.Blocks = (size + 511) / 512
	}
	return a
}

func (n *Node) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (child *fs.Inode, errno syscall.Errno) {
	done := n.observeBegin("lookup")
	defer func() { done(errno) }()
	p := path.Join(n.currentPath(), name)
	// A path the configuration declares local may not fall through to the
	// daemon when the rule cannot be applied: the daemon's same-named entry is
	// the wrong content, and answering with it would silently move the name to
	// the other side. A rule that matched but cannot resolve yet keeps its
	// zero cache timeout below, so a late anchor is re-evaluated on the next
	// lookup instead of being remembered as absent.
	matched, err := n.state.RefreshDynamicMatched(p)
	if err != nil {
		if errno := errnoFromErr(err); errno != 0 && errno != syscall.ENOENT {
			return nil, errno
		}
		if matched {
			return nil, syscall.ENOENT
		}
	}
	src, errno := n.lookupBacking(p)
	if errno != 0 {
		if errno == syscall.ENOENT {
			if _, _, _, _, ok := n.state.dynamicTreeFor(p); ok {
				z := time.Duration(0)
				out.SetEntryTimeout(z)
				out.SetAttrTimeout(z)
			}
		}
		return nil, errno
	}
	return n.newEntry(ctx, p, src, out), 0
}

func (n *Node) lookupBacking(p string) (backing, syscall.Errno) {
	r := n.state.route(p)
	// A result this view already holds is answered without the daemon. A name
	// this session created is never retained, so it is absent here and its
	// query below reaches the daemon.
	if held, ok := n.state.retainedResolve(p); ok {
		// A retained answer describes the daemon's tree. This path may belong to
		// a declared local tree, an asset or a mount point instead, so the route
		// decides whether the answer is usable at all.
		switch r.kind {
		case sourceRemote, sourceUnion:
			return held, 0
		}
	}
	src := backing{kind: r.kind, attr: r.attr, readOnly: r.readOnly, link: r.link, tree: r.tree}
	switch r.kind {
	case sourceHost:
		host, owned, err := n.state.resolveHost(p, r)
		if err != nil {
			return backing{}, errnoFromErr(err)
		}
		if owned {
			defer host.close()
		}
		attr, err := host.stat()
		if err != nil {
			return backing{}, errnoFromErr(err)
		}
		src.attr, src.link = attr, host.link
		if r.asset != nil {
			src.host = host
		} else {
			src.readOnly = src.readOnly || n.state.protected[[2]uint64{attr.Dev, attr.Ino}]
		}
	case sourceResolver:
		attr, errno := resolverStat(p)
		if errno != 0 {
			return backing{}, errno
		}
		src.attr = attr
	case sourceRemote:
		sent := n.state.beginRequest()
		attr, created, volatile, errno := n.remoteStat(p)
		if errno != 0 {
			return backing{}, errno
		}
		src.attr = attr
		n.state.retainResolve(p, src, created, volatile, sent)
	case sourceUnion:
		sent := n.state.beginRequest()
		attr, created, volatile, errno := n.remoteStat(p)
		if errno == 0 && kind(attr.Mode) == proto.SIFDIR {
			src.attr = attr
		} else if errno != 0 && errno != syscall.ENOENT && errno != syscall.ENOTDIR {
			return backing{}, errno
		}
		// A structural ancestor of a declared local tree exists in the view
		// whether or not the daemon has that directory; when it does, the
		// attributes above are the daemon's and must not outlive a disconnect.
		n.state.retainResolve(p, src, created, volatile, sent)
	case sourceSynthetic:
		if src.attr.Mode == 0 {
			if child := n.GetChild(path.Base(p)); child != nil {
				if node, ok := child.Operations().(*Node); ok && node.src.kind == sourceSynthetic {
					return node.src, 0
				}
			}
			return backing{}, syscall.ENOENT
		}
	}
	return src, 0
}

func (n *Node) newEntry(ctx context.Context, p string, src backing, out *fuse.EntryOut) *fs.Inode {
	inoN := ino(p)
	switch src.kind {
	case sourceHost:
		inoN = identityIno("host", src.attr, p)
	case sourceResolver:
		inoN = identityIno("resolver", src.attr, p)
	case sourceRemote:
		inoN = remoteIno(src.attr, p)
	case sourceUnion:
		if src.attr.Ino != 0 {
			inoN = remoteIno(src.attr, p)
		}
	}
	out.Attr = attrOfRemote(src.attr, inoN)
	gen := uint64(src.kind)*2 + 1
	if src.readOnly {
		gen++
	}
	if src.tree != nil {
		gen ^= ino(src.tree.prefix)
	}
	// Local answers may be kept by the kernel: no daemon is involved, so a lost
	// connection cannot turn them into a stale success. Anything derived from
	// the daemon is retained by the view instead, which drops its results when
	// the connection dies; the kernel is told nothing, so it asks again every
	// time and the view decides whether a request is needed.
	// Resolver files follow a client path that can change between lookups, so
	// the kernel is told nothing and every access asks this view again.
	if !remoteDerived(src) && src.readOnly && src.kind != sourceResolver {
		out.SetEntryTimeout(EntryRetention)
		out.SetAttrTimeout(EntryRetention)
	}
	stable := fs.StableAttr{Mode: kind(src.attr.Mode), Ino: inoN, Gen: gen}
	if existing := n.GetChild(path.Base(p)); existing != nil && existing.StableAttr() == stable {
		return existing
	}
	child := &Node{lay: n.lay, state: n.state, path: p, src: src}
	if src.kind == sourceSynthetic {
		return n.NewPersistentInode(ctx, child, stable)
	}
	return n.NewInode(ctx, child, stable)
}

// remoteStat asks the daemon about one path. The second result reports whether
// this session established the name and the third whether one of the session's
// commands was running when the answer was produced. The daemon alone can
// answer both: the session also creates names through the commands it runs
// there, and those never pass through the view's own callbacks.
func (n *Node) remoteStat(p string) (proto.Attr, bool, bool, syscall.Errno) {
	if n.lay.Remote == nil {
		return proto.Attr{}, false, false, syscall.EIO
	}
	resp, err := n.lay.Remote.Do(&proto.FxReq{Op: proto.FxStat, Path: p})
	if err != nil {
		return proto.Attr{}, false, false, errnoFromErr(err)
	}
	if resp == nil {
		return proto.Attr{}, false, false, syscall.EIO
	}
	if errno := respErrno(resp); errno != 0 {
		if errno == syscall.ENOENT || errno == syscall.ENOTDIR {
			n.state.content.invalidate(p)
		}
		return proto.Attr{}, false, false, errno
	}
	if resp.Kind != proto.KStat {
		return proto.Attr{}, false, false, syscall.EIO
	}
	n.state.content.reconcile(p, resp.Attr)
	return resp.Attr, resp.Created, resp.Volatile, 0
}

func (n *Node) remoteStatfs(p string) (proto.Statfs, syscall.Errno) {
	if n.lay.Remote == nil {
		return proto.Statfs{}, syscall.EIO
	}
	resp, err := n.lay.Remote.Do(&proto.FxReq{Op: proto.FxStatfs, Path: p})
	if err != nil {
		return proto.Statfs{}, errnoFromErr(err)
	}
	if resp == nil {
		return proto.Statfs{}, syscall.EIO
	}
	if errno := respErrno(resp); errno != 0 {
		return proto.Statfs{}, errno
	}
	if resp.Kind != proto.KStatfs {
		return proto.Statfs{}, syscall.EIO
	}
	return resp.Statfs, 0
}

// Statfs routes a capacity query to the source side that hosts this node.
// The node keeps the source chosen when it was established, so a path later
// covered by a different rule cannot redirect an open handle's query. Only a
// successful remote result is retained, for one second from its arrival; local
// sources are queried every time, and a lost connection wins over a hit.
func (n *Node) Statfs(ctx context.Context, out *fuse.StatfsOut) syscall.Errno {
	p := n.currentPath()
	remote := n.src.kind == sourceRemote || n.src.kind == sourceUnion
	if n.src.kind == sourceHost && kind(n.src.attr.Mode) == proto.SIFDIR && n.state != nil && n.state.hasExclusionBelow(p) {
		// A directory whose rules merge local and remote children answers as
		// the daemon's same path, even when one side currently has none.
		remote = true
	}
	if remote {
		if n.lay.Remote == nil {
			if n.state != nil {
				n.state.forgetStatfs(p, n.state.beginRequest())
			}
			return syscall.EIO
		}
		if n.state != nil {
			checker, hasState := n.lay.Remote.(connectionState)
			connected := !hasState || checker.Connected()
			if connected {
				if st, ok := n.state.retainedStatfs(p); ok {
					if !hasState || checker.Connected() {
						fillStatfsOut(out, st)
						return 0
					}
					connected = false
				}
			}
			if !connected {
				n.state.connectionLost()
			}
		}
		var sent freshness
		if n.state != nil {
			sent = n.state.beginRequest()
		}
		st, errno := n.remoteStatfs(p)
		if errno != 0 {
			if n.state != nil {
				n.state.forgetStatfs(p, sent)
			}
			return errno
		}
		if n.state != nil {
			n.state.retainStatfs(p, st, sent)
		}
		fillStatfsOut(out, st)
		return 0
	}
	if n.src.kind == sourceHost {
		host, owned, errno := n.hostMetadata()
		if errno != 0 {
			return errno
		}
		if owned {
			defer host.close()
		}
		st, err := host.statfs()
		if err != nil {
			return errnoFromErr(err)
		}
		fillStatfsOut(out, st)
		return 0
	}
	if n.src.kind == sourceResolver {
		// Resolver paths are local files the client owns, so their capacity is
		// the local filesystem's, not the daemon's.
		st, err := statfsPath(p)
		if err != nil {
			return errnoFromErr(err)
		}
		fillStatfsOut(out, st)
		return 0
	}
	// Synthetic session facilities and structural sandbox links have no
	// source filesystem on either side; refusing is honest and never invents
	// zero capacity.
	return syscall.ENOSYS
}

func fillStatfsOut(out *fuse.StatfsOut, st proto.Statfs) {
	out.Blocks = st.Blocks
	out.Bfree = st.Bfree
	out.Bavail = st.Bavail
	out.Files = st.Files
	out.Ffree = st.Ffree
	out.Bsize = st.Bsize
	out.Frsize = st.Frsize
	out.NameLen = st.Namelen
}

// hostMetadata uses the mapping selected at Lookup. It never asks the policy
// again or follows a sandbox symlink inside a host configuration tree.
func (n *Node) hostMetadata() (*hostObject, bool, syscall.Errno) {
	if n.src.host != nil {
		return n.src.host, false, 0
	}
	p := n.currentPath()
	if p == "" {
		return nil, false, syscall.ENOENT
	}
	host, err := n.src.tree.lookup(p)
	if err != nil {
		return nil, false, errnoFromErr(err)
	}
	if !sameIdentity(n.src.attr, host.attr) {
		host.close()
		return nil, false, syscall.ESTALE
	}
	return host, true, 0
}

func (n *Node) Readdir(ctx context.Context) (stream fs.DirStream, errno syscall.Errno) {
	f, _, errno := n.OpendirHandle(ctx, uint32(os.O_RDONLY))
	if errno != 0 {
		return nil, errno
	}
	h := f.(*handle)
	if errno := h.loadEntries(); errno != 0 {
		h.Release(ctx)
		return nil, errno
	}
	// The handle holds the listing already, so the stream converts one entry
	// per Next instead of materialising a second, differently typed copy of
	// every name before the caller has read the first one.
	return &dirStream{h: h}, 0
}

// dirStream walks a listing the handle loaded. Close releases the descriptor
// the handle opened, so a consumer that stops early still closes it.
type dirStream struct {
	h      *handle
	offset int
	closed bool
}

func (s *dirStream) HasNext() bool { return s.offset < len(s.h.ents) }

func (s *dirStream) Next() (fuse.DirEntry, syscall.Errno) {
	if s.offset >= len(s.h.ents) {
		return fuse.DirEntry{}, 0
	}
	entry := s.h.ents[s.offset]
	s.offset++
	return fuse.DirEntry{Name: entry.Name, Mode: kind(entry.Mode)}, 0
}

func (s *dirStream) Close() {
	if s.closed {
		return
	}
	s.closed = true
	s.h.Release(context.Background())
}

func (n *Node) Getattr(ctx context.Context, f fs.FileHandle, out *fuse.AttrOut) (errno syscall.Errno) {
	done := n.observeBegin("getattr")
	defer func() { done(errno) }()
	if h, ok := f.(*handle); ok {
		return n.handleGetattr(h, out)
	}
	p := n.currentPath()
	// A retained reply only applies while the current decision still answers
	// from the daemon: an exclusion or a deeper local rule can move the path
	// to the other side, and the other side's attributes must not be served
	// from a cached answer.
	if r := n.state.route(p); r.kind == sourceRemote || r.kind == sourceUnion {
		if held, ok := n.state.retainedResolve(p); ok && remoteDerived(held) {
			out.Attr = attrOfRemote(held.attr, remoteIno(held.attr, p))
			return 0
		}
	}
	switch n.src.kind {
	case sourceHost:
		host, owned, errno := n.hostMetadata()
		if errno != 0 {
			return errno
		}
		if owned {
			defer host.close()
		}
		attr, err := host.stat()
		if err != nil {
			return errnoFromErr(err)
		}
		out.Attr = attrOfRemote(attr, identityIno("host", attr, p))
		out.SetTimeout(EntryRetention)
	case sourceResolver:
		attr, errno := resolverStat(p)
		if errno != 0 {
			return errno
		}
		out.Attr = attrOfRemote(attr, identityIno("resolver", attr, p))
	case sourceRemote, sourceUnion:
		if n.src.kind == sourceUnion && n.src.attr.Ino == 0 {
			out.Attr = attrOfRemote(n.src.attr, ino(p))
			out.SetTimeout(EntryRetention)
			return 0
		}
		sent := n.state.beginRequest()
		attr, created, volatile, errno := n.remoteStat(p)
		if errno != 0 {
			return errno
		}
		if !sameIdentity(n.src.attr, attr) {
			n.state.forgetMetaPath(p)
			return syscall.ESTALE
		}
		// The reply just obtained is the one worth keeping: retaining n.src
		// would store the attributes the node was created with, so the next
		// query inside the window could read back a value this one replaced.
		fresh := n.src
		fresh.attr = attr
		n.state.retainResolve(p, fresh, created, volatile, sent)
		out.Attr = attrOfRemote(attr, remoteIno(attr, p))
	default:
		out.Attr = attrOfRemote(n.src.attr, ino(p))
		out.SetTimeout(EntryRetention)
	}
	return 0
}

func (n *Node) Readlink(ctx context.Context) (data []byte, errno syscall.Errno) {
	done := n.observeBegin("readlink")
	defer func() { done(errno) }()
	if n.src.kind == sourceHost || n.src.kind == sourceLink {
		if kind(n.src.attr.Mode) != proto.SIFLNK {
			return nil, syscall.EINVAL
		}
		return []byte(n.src.link), 0
	}
	if n.src.kind != sourceRemote {
		return nil, syscall.EINVAL
	}
	resp, err := n.lay.Remote.Do(&proto.FxReq{Op: proto.FxReadlink, Path: n.currentPath()})
	if err != nil {
		return nil, errnoFromErr(err)
	}
	if resp == nil {
		return nil, syscall.EIO
	}
	if resp.Errno != 0 {
		return nil, syscall.Errno(resp.Errno)
	}
	if resp.Kind != proto.KLink {
		return nil, syscall.EINVAL
	}
	return resp.Data, 0
}

// A handle is one open descriptor. A local file holds a real host fd; a
// remote file holds a live daemon handle and every read, write, fsync and
// stat asks the file where it actually lives. Nothing is ever copied off the
// daemon into a scratch snapshot: an in-place write by another client has to
// be seen by the next read of an existing descriptor.
type handle struct {
	// fd is a live local descriptor; every IO/metadata operation uses it.
	fd *os.File
	// rhandle is the daemon-side handle for a remote file, 0 when unset.
	rhandle uint64
	// dir marks a directory handle opened by OpendirHandle; Release closes
	// it as a directory descriptor and Fsyncdir syncs it.
	dir bool
	// diroff walks a remote listing one entry per Readdirent call.
	diroff int
	ents   []proto.DirEntry
	// dirent is the one entry Readdirent hands out. go-fuse copies the value it
	// points at before asking for the next one, so a single scratch slot
	// replaces one heap allocation per listed name.
	dirent fuse.DirEntry
	path   string
	lay    *Layout
	state  *mountState
	// base records the opened inode for creation replies. Descriptor stats are
	// always fresh fstat requests and never depend on this snapshot.
	base proto.Attr
	// appendOnly marks handles opened for append: the daemon fd carries
	// O_APPEND and a positioned write is sent with Offset -1.
	appendOnly bool
	readOnly   bool
	// resolver marks a handle opened for an implicit resolver file; its inode
	// identity uses the resolver domain so fstat agrees with lookup.
	resolver bool
	listed   bool
	// phantom marks a handle for a sandbox-reserved bind target: the launcher
	// mounts a real file there, so the daemon is never consulted.
	phantom bool
	// readOnlyOpen records that the descriptor was opened without any write
	// intent. Closing it has no durability to wait for, so the implicit sync a
	// close performs is skipped; an explicit fsync still reaches the daemon.
	readOnlyOpen bool
	// cachedBytes is a read-only handle's snapshot of cached remote content.
	// An open handle keeps the bytes it opened with even if the path-level
	// cache is later invalidated by the watcher or a remote replace.
	cachedBytes []byte
	// cacheEpoch is the session cache generation the bytes were taken under.
	// A disconnect or watcher failure bumps it, turning later reads on this
	// handle into an explicit failure instead of serving stale content.
	cacheEpoch uint64
	// cacheAttrs marks a handle whose metadata comes from the cached snapshot
	// rather than a remote descriptor.
	cacheAttrs bool
	// openedCreated and openedVolatile carry the daemon's provenance for the
	// attributes the open returned, so a metadata target can tell a fresh
	// remote snapshot from one this session may have just changed.
	openedCreated  bool
	openedVolatile bool
}

func (b *backing) hostWritable() bool {
	return b.kind == sourceHost && !b.readOnly && kind(b.attr.Mode) != proto.SIFLNK
}

// remoteDerived reports whether the answer came from the daemon. Structural
// union directories whose daemon stat failed keep an inode number of zero: they
// exist only because a local tree is declared under them, so the view owns that
// answer and the kernel may keep it.
func remoteDerived(b backing) bool {
	return b.kind == sourceRemote || (b.kind == sourceUnion && b.attr.Ino != 0)
}

// OpendirHandle keeps the real directory inode for listing and fsync. Union
// directories merge only concrete local names into the daemon listing.
func (n *Node) OpendirHandle(ctx context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	if kind(n.src.attr.Mode) != proto.SIFDIR && n.src.attr.Mode != 0 {
		return nil, 0, syscall.ENOTDIR
	}
	p := n.currentPath()
	var h *handle
	switch n.src.kind {
	case sourceHost:
		host, owned, errno := n.hostMetadata()
		if errno != 0 {
			return nil, 0, errno
		}
		if owned {
			defer host.close()
		}
		fd, err := host.open(uint32(os.O_RDONLY | syscall.O_DIRECTORY))
		if err != nil {
			return nil, 0, errnoFromErr(err)
		}
		h = &handle{fd: fd, base: n.src.attr, readOnly: n.src.readOnly}
	case sourceResolver:
		return nil, 0, syscall.ENOTDIR
	case sourceSynthetic:
		h = &handle{phantom: true, base: n.src.attr, readOnly: true}
	default:
		var errno syscall.Errno
		h, _, errno = n.openRemote(p, uint32(os.O_RDONLY|syscall.O_DIRECTORY), 0)
		if errno != 0 {
			if n.src.kind != sourceUnion || errno != syscall.ENOENT && errno != syscall.ENOTDIR {
				return nil, 0, errno
			}
			h = &handle{phantom: true, base: n.src.attr, readOnly: true}
		} else if (n.src.kind == sourceRemote || n.src.attr.Ino != 0) && !sameIdentity(n.src.attr, h.base) {
			h.Release(ctx)
			n.state.forgetMetaPath(p)
			return nil, 0, syscall.ESTALE
		}
	}
	h.dir, h.path, h.lay, h.state = true, p, n.lay, n.state
	return h, 0, 0
}

func (h *handle) loadEntries() (errno syscall.Errno) {
	if h.listed {
		return 0
	}
	// The kernel opens a directory through OpendirHandle and walks it with
	// Readdirent, so Node.Readdir never runs on a mount. Measuring the listing
	// at load time records readdir on both paths once, however many entries
	// Readdirent hands out.
	done := h.observeBegin("readdir")
	defer func() { done(errno) }()
	var entries []proto.DirEntry
	if h.fd != nil {
		local, err := h.fd.ReadDir(-1)
		if err != nil {
			return errnoFromErr(err)
		}
		// A local directory that contains an exclusion boundary is only a
		// partial answer: entries the decision assigns elsewhere must not be
		// listed from this side, and the daemon's side is merged below through
		// the overlay.
		boundary := h.state.hasExclusionBelow(h.path)
		entries = make([]proto.DirEntry, len(local))
		keep := 0
		for _, entry := range local {
			mode := uint32(proto.SIFREG)
			switch {
			case entry.IsDir():
				mode = proto.SIFDIR
			case entry.Type()&os.ModeSymlink != 0:
				mode = proto.SIFLNK
			}
			child := proto.DirEntry{Name: entry.Name(), Mode: mode}
			if boundary {
				if h.state.route(path.Join(h.path, child.Name)).kind != sourceHost {
					continue
				}
			}
			entries[keep] = child
			keep++
		}
		entries = entries[:keep]
		if boundary {
			remote, errno := h.remoteEntries()
			if errno != 0 {
				return errno
			}
			entries = append(entries, remote...)
		}
		sortEntries(entries)
	} else if h.rhandle != 0 {
		id := dirID{dev: h.base.Dev, ino: h.base.Ino}
		held, ok := []proto.DirEntry(nil), false
		// An enumeration result is retained like a resolution: re-reading the
		// same inode inside its window reuses the result that was obtained
		// then, and does not restart the window. The key is the inode, not the
		// path: a directory replaced at this path is another directory, and a
		// handle answers for the one it opened.
		if id.ino != 0 {
			held, ok = h.state.retainedListing(id)
		}
		if ok {
			// The view owns the retained slice. It is read here and never
			// written: a merge below builds its own slice first.
			entries = held
		} else {
			sent := h.state.beginRequest()
			resp, err := h.lay.Remote.Do(&proto.FxReq{Op: proto.FxList, Handle: h.rhandle, Path: h.path})
			if err != nil {
				return errnoFromErr(err)
			}
			if resp == nil {
				return syscall.EIO
			}
			if resp.Errno != 0 {
				return syscall.Errno(resp.Errno)
			}
			if resp.Kind != proto.KDir {
				return syscall.EIO
			}
			// The decoded reply belongs to this handle; the retained listing
			// shares the slice instead of copying it a second time. Sorting it
			// once here also keeps every later read of the stored listing in
			// one order, which the shared slice must not be re-sorted into.
			entries = resp.Ents
			sortEntries(entries)
			// The daemon names the directory the listing was read from. When it
			// cannot confirm that name, no child is filed under a path: the
			// inode may have been replaced or renamed since the handle opened.
			h.state.retainListing(id, resp.DirPath, entries, resp.Volatile, sent)
		}
	}
	// Only a view that declares a child here, or that has a glob which can
	// claim one, overrides the daemon's answer. Otherwise the stored listing is
	// served as it stands.
	if view := h.state.overlayView(h.path, entries); len(view.shadow) != 0 || len(view.entries) != 0 {
		// A merge never writes into entries: it may be the retained listing,
		// and filtering it in place would corrupt what the view serves next.
		merged := make([]proto.DirEntry, 0, len(entries)+len(view.entries))
		for _, entry := range entries {
			if view.shadow[entry.Name] {
				continue
			}
			merged = append(merged, entry)
		}
		if len(view.entries) != 0 {
			positions := make(map[string]int, len(merged)+len(view.entries))
			for i, entry := range merged {
				positions[entry.Name] = i
			}
			for _, entry := range view.entries {
				if i, exists := positions[entry.Name]; exists {
					merged[i] = entry
					continue
				}
				merged = append(merged, entry)
			}
			sortEntries(merged)
		}
		entries = merged
	}
	h.ents, h.listed = entries, true
	return 0
}

// remoteEntries lists the daemon's children of a local directory whose
// descendants include an ownership boundary. The caller merges them with the
// local entries it kept, so a child the decision answers on the other side is
// never listed twice. Only names the daemon owns are returned: a name this
// machine claimed stays on this side.
func (h *handle) remoteEntries() ([]proto.DirEntry, syscall.Errno) {
	resp, err := h.lay.Remote.Do(&proto.FxReq{Op: proto.FxList, Path: h.path})
	if err != nil {
		return nil, errnoFromErr(err)
	}
	if resp == nil {
		return nil, syscall.EIO
	}
	if resp.Errno != 0 {
		errno := syscall.Errno(resp.Errno)
		// A directory the daemon does not have simply has no remote entries;
		// every other failure is reported to the caller.
		if errno == syscall.ENOENT || errno == syscall.ENOTDIR {
			return nil, 0
		}
		return nil, errno
	}
	if resp.Kind == proto.KNone || resp.Kind == proto.KErr {
		return nil, 0
	}
	if resp.Kind != proto.KDir {
		return nil, syscall.EIO
	}
	kept := make([]proto.DirEntry, 0, len(resp.Ents))
	for _, entry := range resp.Ents {
		switch h.state.route(path.Join(h.path, entry.Name)).kind {
		case sourceRemote, sourceUnion:
			kept = append(kept, entry)
		}
	}
	return kept, 0
}

func (h *handle) Readdirent(ctx context.Context) (*fuse.DirEntry, syscall.Errno) {
	if errno := h.loadEntries(); errno != 0 {
		return nil, errno
	}
	if h.diroff >= len(h.ents) {
		return nil, 0
	}
	entry := h.ents[h.diroff]
	h.diroff++
	h.dirent = fuse.DirEntry{Name: entry.Name, Mode: kind(entry.Mode)}
	return &h.dirent, 0
}

// sortEntries puts a listing in name order. The daemon lists in directory
// order, and a merge adds names that are not in it, so every listing this view
// serves or stores is ordered once, where it is produced.
func sortEntries(entries []proto.DirEntry) {
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
}

func (h *handle) Seekdir(ctx context.Context, off uint64) syscall.Errno {
	if errno := h.loadEntries(); errno != 0 {
		return errno
	}
	if off > uint64(len(h.ents)) {
		return syscall.EINVAL
	}
	h.diroff = int(off)
	return 0
}

func (h *handle) Releasedir(ctx context.Context, flags uint32) { h.Release(ctx) }

// Fsyncdir syncs a directory descriptor, as an fsync(dirfd) proof requires.
// go-fuse routes FSYNC with a directory handle here when the handle
// implements FileFsyncdirer; the descriptor is the one OpendirHandle opened.
func (h *handle) Fsyncdir(ctx context.Context, flags uint32) syscall.Errno {
	if h.fd != nil {
		err := h.fd.Sync()
		if err != nil {
			switch {
			case errors.Is(err, syscall.EINVAL), errors.Is(err, syscall.ENOTSUP):
				return 0
			}
			return errnoFromErr(err)
		}
		return 0
	}
	if h.rhandle != 0 {
		resp, err := h.lay.Remote.Do(&proto.FxReq{Op: proto.FxFsync, Handle: h.rhandle, Flags: flags})
		if err != nil {
			return errnoFromErr(err)
		}
		if resp.Errno != 0 {
			return syscall.Errno(resp.Errno)
		}
		return 0
	}
	// A synthetic placeholder has nothing to sync: the launcher owns the bind
	// target, and this filesystem never wrote to it.
	return 0
}

// Flush is what a closed fd actually waits for. Programs that append with >> in
// a loop rely on it: they write, flush, write, flush. Without it the bytes sit
// in the handle until the file is finally released, and an append that reopens
// the path in between sees nothing.
//
// A descriptor opened without write intent has nothing to make durable, so the
// implicit sync a close would otherwise send is skipped. Release still closes
// the daemon descriptor, so locks are released on the real handle either way,
// and a program's own fsync is unaffected because it arrives as an explicit
// Fsync rather than through this path.
func (h *handle) Flush(ctx context.Context) syscall.Errno {
	if h.readOnlyOpen {
		return 0
	}
	return h.syncRemote(ctx, 0, "flush")
}

// Fsync is the node-level form, which go-fuse dispatches when a handler
// implements NodeFsyncer. Both forms exist because the kernel does not
// distinguish them and go-fuse prefers the file handle.
func (n *Node) Fsync(ctx context.Context, f fs.FileHandle, flags uint32) syscall.Errno {
	if h, ok := f.(*handle); ok {
		return h.Fsync(ctx, flags)
	}
	return 0
}

// Fsync answers the durability request programs actually make. SQLite and
// every editor that writes a file then fsyncs rely on it; without an
// implementation the kernel answers ENOTSUP, which agents report as
// "EIO: i/o error, write" and retry forever.
func (h *handle) Fsync(ctx context.Context, flags uint32) syscall.Errno {
	return h.syncRemote(ctx, flags, "")
}

// syncRemote distinguishes a close-time flush from an explicit fsync only for
// write-path observation; the daemon performs the same sync either way.
func (h *handle) syncRemote(ctx context.Context, flags uint32, arg string) syscall.Errno {
	if h.phantom {
		return 0
	}
	if h.cacheAttrs {
		return 0
	}
	if h.fd != nil {
		if err := h.fd.Sync(); err != nil {
			switch {
			case errors.Is(err, syscall.EINVAL), errors.Is(err, syscall.ENOTSUP):
				return 0
			}
			return errnoFromErr(err)
		}
		return 0
	}
	if h.rhandle != 0 {
		resp, err := h.lay.Remote.Do(&proto.FxReq{Op: proto.FxFsync, Handle: h.rhandle, Flags: flags, Arg: arg})
		if err != nil {
			return errnoFromErr(err)
		}
		if resp.Errno != 0 {
			return syscall.Errno(resp.Errno)
		}
		return 0
	}
	// A remote handle with no daemon descriptor and no local fd has nothing
	// real to sync; claiming success would be a lie about durability.
	return syscall.EBADF
}

// Release closes the descriptor. A remote handle's bytes are already on the
// daemon, so there is nothing left to write back — dirty temp files and
// whole-file snapshots no longer exist.
func (h *handle) Release(ctx context.Context) syscall.Errno {
	if h.fd != nil {
		h.fd.Close()
		h.fd = nil
	}
	if h.rhandle != 0 {
		_, err := h.lay.Remote.Do(&proto.FxReq{Op: proto.FxClose, Handle: h.rhandle})
		if err != nil {
			return errnoFromErr(err)
		}
		h.rhandle = 0
	}
	return 0
}

// writeFlags are the open flags that give a descriptor write intent. A handle
// opened with none of them has nothing a close-time sync could make durable.
const writeFlags = uint32(os.O_WRONLY | os.O_RDWR | os.O_TRUNC | os.O_APPEND | os.O_CREATE)

func (n *Node) Open(ctx context.Context, flags uint32) (fh fs.FileHandle, openFlags uint32, errno syscall.Errno) {
	done := n.observeBegin("open")
	defer func() { done(errno) }()
	writes := flags&writeFlags != 0
	p := n.currentPath()
	switch n.src.kind {
	case sourceHost:
		if writes && n.src.readOnly {
			return nil, 0, syscall.EROFS
		}
		host, owned, errno := n.hostMetadata()
		if errno != 0 {
			return nil, 0, errno
		}
		if owned {
			defer host.close()
		}
		fd, err := host.open(flags)
		if err != nil {
			return nil, 0, errnoFromErr(err)
		}
		return &handle{fd: fd, path: p, lay: n.lay, base: n.src.attr, readOnly: n.src.readOnly, readOnlyOpen: !writes, appendOnly: flags&uint32(os.O_APPEND) != 0}, 0, 0
	case sourceResolver:
		if writes {
			return nil, 0, syscall.EROFS
		}
		if flags&uint32(syscall.O_DIRECTORY) != 0 {
			return nil, 0, syscall.ENOTDIR
		}
		fd, err := os.Open(p)
		if err != nil {
			return nil, 0, errnoFromErr(err)
		}
		return &handle{fd: fd, path: p, lay: n.lay, base: n.src.attr, readOnly: true, readOnlyOpen: true, resolver: true}, 0, 0
	case sourceSynthetic:
		if writes {
			return nil, 0, syscall.EROFS
		}
		if kind(n.src.attr.Mode) == proto.SIFDIR {
			return nil, 0, syscall.EISDIR
		}
		return &handle{path: p, lay: n.lay, base: n.src.attr, phantom: true, readOnly: true}, 0, 0
	case sourceUnion:
		return nil, 0, syscall.EISDIR
	case sourceLink:
		return nil, 0, syscall.ELOOP
	}
	if !writes && n.state != nil && kind(n.src.attr.Mode) == proto.SIFREG && n.state.cacheTarget(p) {
		if h, openFlags, errno, handled := n.openCachedRemote(p, flags); handled {
			if h == nil || errno != 0 {
				return nil, 0, errno
			}
			return h, openFlags, errno
		}
	}
	// Defer truncation until the opened descriptor's identity agrees with the
	// inode Lookup returned. A racing pathname replacement is never corrupted.
	metaOpen := !writes && n.state != nil && n.state.metaTarget(p)
	var sent freshness
	if metaOpen {
		sent = n.state.beginRequest()
	}
	h, _, errno := n.openRemote(p, flags&^uint32(os.O_TRUNC)|uint32(syscall.O_NOFOLLOW), 0)
	if errno != 0 {
		return nil, 0, errno
	}
	if !sameIdentity(n.src.attr, h.base) {
		h.Release(ctx)
		n.state.forgetMetaPath(p)
		return nil, 0, syscall.ESTALE
	}
	if metaOpen {
		fresh := n.src
		fresh.attr = h.base
		n.state.syncOpenMeta(p, fresh, h.openedCreated, h.openedVolatile, sent)
	}
	if flags&uint32(os.O_TRUNC) != 0 {
		// The length travels in Offset, the field the daemon truncates to.
		truncateErrno := n.metaErr(&proto.FxReq{Op: proto.FxFtruncate, Handle: h.rhandle, Offset: 0})
		n.state.forgetWriteIdentity(h.base.Dev, h.base.Ino, p)
		if truncateErrno != 0 {
			h.Release(ctx)
			return nil, 0, truncateErrno
		}
	}
	// Reads always reach the live daemon descriptor. Mmap capability, when the
	// kernel supports direct-IO mmap, is negotiated by the mount controller.
	return h, fuse.FOPEN_DIRECT_IO, 0
}

func (n *Node) Read(ctx context.Context, f fs.FileHandle, dest []byte, off int64) (result fuse.ReadResult, errno syscall.Errno) {
	done := n.observeBegin("read")
	defer func() { done(errno) }()
	h, ok := f.(*handle)
	if !ok {
		return nil, syscall.EBADF
	}
	if h.phantom {
		return fuse.ReadResultData(nil), 0
	}
	if h.fd != nil {
		count, err := h.fd.ReadAt(dest, off)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, errnoFromErr(err)
		}
		return fuse.ReadResultData(dest[:count]), 0
	}
	if h.cacheAttrs {
		if h.state != nil && h.state.cacheEpoch() != h.cacheEpoch {
			return nil, syscall.EIO
		}
		if off < 0 {
			return nil, syscall.EINVAL
		}
		if off >= int64(len(h.cachedBytes)) {
			return fuse.ReadResultData(nil), 0
		}
		end := int64(len(h.cachedBytes))
		if off+int64(len(dest)) < end {
			end = off + int64(len(dest))
		}
		return fuse.ReadResultData(h.cachedBytes[off:end]), 0
	}
	if h.rhandle == 0 {
		return nil, syscall.EBADF
	}
	// The mount sets max_read to proto.MaxIO, so the kernel asks for at most one
	// reply's worth per request: dest needs no refill loop and the reply's bytes
	// are handed back as they arrived. The frame that carried them belongs to
	// this reply alone, so nothing can reuse them under the caller.
	size := min(len(dest), int(proto.MaxIO))
	resp, err := h.lay.Remote.Do(&proto.FxReq{Op: proto.FxPread, Handle: h.rhandle, Offset: off, Size: uint32(size)})
	if err != nil {
		return nil, errnoFromErr(err)
	}
	if resp == nil || len(resp.Data) > size {
		return nil, syscall.EIO
	}
	if resp.Errno != 0 {
		return nil, syscall.Errno(resp.Errno)
	}
	return fuse.ReadResultData(resp.Data), 0
}

func (n *Node) Write(ctx context.Context, f fs.FileHandle, data []byte, off int64) (written uint32, errno syscall.Errno) {
	done := n.observeBegin("write")
	defer func() { done(errno) }()
	h, ok := f.(*handle)
	if !ok {
		return 0, syscall.EBADF
	}
	if h.readOnly || h.phantom {
		return 0, syscall.EROFS
	}
	if h.fd != nil {
		// A file opened with O_APPEND rejects WriteAt outright; its writes must
		// go through Write, which the kernel positions at the end. Agents open
		// their own logs and transcripts that way.
		var cnt int
		var err error
		if h.appendOnly {
			cnt, err = h.fd.Write(data)
		} else {
			cnt, err = h.fd.WriteAt(data, off)
		}
		if err != nil {
			return 0, errnoFromErr(err)
		}
		return uint32(cnt), 0
	}
	if h.rhandle == 0 {
		return 0, syscall.EIO
	}
	if n.state != nil {
		defer n.state.forgetWriteIdentity(h.base.Dev, h.base.Ino, h.path)
	}
	// The daemon-side fd enforces O_APPEND itself; a positioned write is a
	// pwrite on the same live descriptor. Chunks stay under the frame limit.
	sent := uint32(0)
	for sent < uint32(len(data)) {
		startSent := sent
		end := sent + proto.MaxIO
		if end > uint32(len(data)) {
			end = uint32(len(data))
		}
		req := &proto.FxReq{
			Op: proto.FxPwrite, Handle: h.rhandle,
			Data: data[sent:end], Offset: off + int64(sent),
		}
		if h.appendOnly {
			req.Offset = -1
		}
		resp, err := h.lay.Remote.Do(req)
		if err != nil {
			return sent, errnoFromErr(err)
		}
		if resp.Errno != 0 {
			return sent, syscall.Errno(resp.Errno)
		}
		if resp == nil {
			return sent, syscall.EIO
		}
		if resp.Count == 0 {
			return sent, syscall.EIO
		}
		sent += resp.Count
		if resp.Count < end-startSent {
			if resp.Batched {
				return sent, 0
			}
		}
	}
	return sent, 0
}

// Setattr handles metadata changes on remote files.
//
// Byte-range locks.
//
// SQLite takes one before it touches a database file and treats a failure as
// "disk I/O error". Locks have to be arbitrated where the bytes live: a
// program running on the daemon, or another client, reaches the same file
// through its own path. A per-mount table here would believe it held a lock
// that the daemon granted to somebody else, so every lock question goes to the
// daemon's own descriptor for this open file. Local trees keep the kernel
// lock on their real fd.

func (n *Node) Getlk(ctx context.Context, f fs.FileHandle, owner uint64, lk *fuse.FileLock, flags uint32, out *fuse.FileLock) syscall.Errno {
	h, _ := f.(*handle)
	if h != nil && h.rhandle != 0 {
		resp, err := h.lay.Remote.Do(&proto.FxReq{
			Op: proto.FxGetlk, Handle: h.rhandle, Owner: owner,
			Lock: &proto.LockInfo{Typ: lk.Typ, Start: lk.Start, End: lk.End, Pid: lk.Pid},
		})
		if err != nil {
			return errnoFromErr(err)
		}
		if resp == nil {
			return syscall.EIO
		}
		if resp.Errno != 0 {
			return syscall.Errno(resp.Errno)
		}
		if resp.Lock != nil {
			setReplyLock(out, resp.Lock.Typ, resp.Lock.Start, resp.Lock.End, resp.Lock.Pid)
		} else {
			out.Typ = syscall.F_UNLCK
		}
		return 0
	}
	if h != nil && h.fd != nil {
		fl, errno := lockRange(lk)
		if errno != 0 {
			return errno
		}
		if err := syscall.FcntlFlock(h.fd.Fd(), syscall.F_GETLK, &fl); err != nil {
			return errnoFromErr(err)
		}
		setReplyLock(out, uint32(fl.Type), uint64(fl.Start), lockRangeEnd(&fl), uint32(fl.Pid))
		return 0
	}
	return syscall.EBADF
}

// lockRange converts one FUSE lock range into the kernel's Flock_t. The range
// is inclusive on the wire and the kernel wants a length, so the shared
// converter owns the arithmetic: a whole-file range would otherwise overflow
// into a negative length and fcntl would answer EINVAL.
func lockRange(lk *fuse.FileLock) (syscall.Flock_t, syscall.Errno) {
	// FUSE's lock types are the kernel's on Linux: 0/1/2 for read, write and
	// unlock, which is what Flock_t.Type expects.
	fl, err := lockrange.ToFlock(int16(lk.Typ), lk.Start, lk.End)
	if err != nil {
		return syscall.Flock_t{}, syscall.EINVAL
	}
	return fl, 0
}

// lockRangeEnd turns the kernel's start and length back into FUSE's inclusive
// end, where a zero length means "to the end of the file".
func lockRangeEnd(fl *syscall.Flock_t) uint64 { return lockrange.End(fl.Start, fl.Len) }

// setReplyLock fills the FUSE reply for a Getlk answer. End-of-file has one
// spelling internally (the maximum) and another on a Linux reply (OFFSET_MAX),
// and the kernel rejects the former outright, so the reply is normalized here
// for local and remote handles alike. An unlocked answer carries no range.
func setReplyLock(out *fuse.FileLock, typ uint32, start, end uint64, pid uint32) {
	out.Typ = typ
	if typ == syscall.F_UNLCK {
		return
	}
	out.Start, out.End, out.Pid = start, lockrange.ReplyEnd(end), pid
}

func (n *Node) Setlk(ctx context.Context, f fs.FileHandle, owner uint64, lk *fuse.FileLock, flags uint32) syscall.Errno {
	return n.setlk(f, owner, lk, flags, false)
}

func (n *Node) Setlkw(ctx context.Context, f fs.FileHandle, owner uint64, lk *fuse.FileLock, flags uint32) syscall.Errno {
	return n.setlk(f, owner, lk, flags, true)
}

func (n *Node) setlk(f fs.FileHandle, owner uint64, lk *fuse.FileLock, flags uint32, wait bool) syscall.Errno {
	h, _ := f.(*handle)
	op := byte(proto.FxSetlk)
	if wait {
		op = proto.FxSetlkw
	}
	flock := flags&fuse.LK_FLOCK != 0
	if h != nil && h.rhandle != 0 {
		resp, err := h.lay.Remote.Do(&proto.FxReq{
			Op: op, Handle: h.rhandle, Owner: owner, LkFlags: flags,
			Lock: &proto.LockInfo{Typ: lk.Typ, Start: lk.Start, End: lk.End, Pid: lk.Pid},
		})
		if err != nil {
			return errnoFromErr(err)
		}
		return respErrno(resp)
	}
	if h != nil && h.fd != nil {
		if flock {
			// flock(2) is a separate lock namespace from POSIX fcntl: route
			// it to the real syscall instead of translating it.
			op := int(0)
			switch lk.Typ {
			case syscall.F_RDLCK:
				op = syscall.LOCK_SH
			case syscall.F_WRLCK:
				op = syscall.LOCK_EX
			case syscall.F_UNLCK:
				op = syscall.LOCK_UN
			default:
				return syscall.EINVAL
			}
			if !wait {
				op |= syscall.LOCK_NB
			}
			if err := syscall.Flock(int(h.fd.Fd()), op); err != nil {
				return errnoFromErr(err)
			}
			return 0
		}
		cmd := syscall.F_SETLK
		if wait {
			cmd = syscall.F_SETLKW
		}
		fl, errno := lockRange(lk)
		if errno != 0 {
			return errno
		}
		if err := syscall.FcntlFlock(h.fd.Fd(), cmd, &fl); err != nil {
			return errnoFromErr(err)
		}
		return 0
	}
	return syscall.EBADF
}

func (n *Node) Setattr(ctx context.Context, f fs.FileHandle, in *fuse.SetAttrIn, out *fuse.AttrOut) (errno syscall.Errno) {
	done := n.observeBegin("setattr")
	defer func() { done(errno) }()
	h, _ := f.(*handle)
	if h != nil && h.phantom {
		return syscall.EROFS
	}
	if h != nil && h.fd != nil {
		if h.readOnly {
			return syscall.EROFS
		}
		if size, ok := in.GetSize(); ok {
			if err := h.fd.Truncate(int64(size)); err != nil {
				return errnoFromErr(err)
			}
		}
		if mode, ok := in.GetMode(); ok {
			if err := h.fd.Chmod(os.FileMode(mode & 0o7777)); err != nil {
				return errnoFromErr(err)
			}
		}
		uid, hasUID := in.GetUID()
		gid, hasGID := in.GetGID()
		if hasUID || hasGID {
			if !hasUID {
				uid = ^uint32(0)
			}
			if !hasGID {
				gid = ^uint32(0)
			}
			if err := h.fd.Chown(int(uid), int(gid)); err != nil {
				return errnoFromErr(err)
			}
		}
		if wantTimes(in) {
			if err := setFileTimes(h.fd, in); err != nil {
				return errnoFromErr(err)
			}
		}
		return n.Getattr(ctx, f, out)
	}
	if n.src.kind == sourceHost {
		host, owned, errno := n.hostMetadata()
		if errno != 0 {
			return errno
		}
		if owned {
			defer host.close()
		}
		if !n.src.hostWritable() {
			return syscall.EROFS
		}
		if size, ok := in.GetSize(); ok {
			fd, err := host.open(uint32(os.O_WRONLY))
			if err != nil {
				return errnoFromErr(err)
			}
			err = fd.Truncate(int64(size))
			fd.Close()
			if err != nil {
				return errnoFromErr(err)
			}
		}
		if mode, ok := in.GetMode(); ok {
			if err := chmodHost(host, mode&0o7777); err != nil {
				return errnoFromErr(err)
			}
		}
		uid, hasUID := in.GetUID()
		gid, hasGID := in.GetGID()
		if hasUID || hasGID {
			if !hasUID {
				uid = ^uint32(0)
			}
			if !hasGID {
				gid = ^uint32(0)
			}
			if err := chownHost(host, int(uid), int(gid)); err != nil {
				return errnoFromErr(err)
			}
		}
		if wantTimes(in) {
			times := host.file
			if times == nil {
				return syscall.EROFS
			}
			if err := setFileTimes(times, in); err != nil {
				return errnoFromErr(err)
			}
		}
		attr, err := host.stat()
		if err != nil {
			return errnoFromErr(err)
		}
		out.Attr = attrOfRemote(attr, identityIno("host", attr, n.currentPath()))
		return 0
	}
	if n.src.kind != sourceRemote && n.src.kind != sourceUnion && (h == nil || h.rhandle == 0) {
		return syscall.EROFS
	}
	if h == nil || h.rhandle == 0 {
		flags := uint32(os.O_RDONLY | syscall.O_NOFOLLOW)
		if _, truncate := in.GetSize(); truncate {
			flags = uint32(os.O_WRONLY | syscall.O_NOFOLLOW)
		}
		var errno syscall.Errno
		h, _, errno = n.openRemote(n.currentPath(), flags, 0)
		if errno != 0 {
			return errno
		}
		defer h.Release(ctx)
		if !sameIdentity(n.src.attr, h.base) {
			n.state.forgetMetaPath(n.currentPath())
			return syscall.ESTALE
		}
	}
	if n.state != nil && h.path != "" {
		defer n.state.forgetWriteIdentity(h.base.Dev, h.base.Ino, h.path)
	}
	truncOp, chmodOp, utimesOp := byte(proto.FxFtruncate), byte(proto.FxFchmod), byte(proto.FxFutimes)
	req := &proto.FxReq{Handle: h.rhandle}
	if size, ok := in.GetSize(); ok {
		// FxFtruncate carries the new length in Offset, which is the field the
		// daemon truncates to. A decimal Arg left Offset at zero, so any
		// requested length became truncate(fd, 0).
		req.Op, req.Offset = truncOp, int64(size)
		if e := n.metaErr(req); e != 0 {
			return e
		}
	}
	if mode, ok := in.GetMode(); ok {
		// FxFchmod carries the permission bits in the typed Mode field and the
		// daemon chmods to exactly that. Encoding them in Arg instead left
		// Mode zero, so every chmod through a descriptor applied chmod(0): a
		// file created 0755 came back 0000 and could not be executed.
		req.Op, req.Mode = chmodOp, mode&0o7777
		if e := n.metaErr(req); e != 0 {
			return e
		}
	}
	_, hasUID := in.GetUID()
	_, hasGID := in.GetGID()
	if hasUID || hasGID {
		return syscall.ENOTSUP
	}
	if wantTimes(in) {
		req.Op, req.Arg = utimesOp, timesArg(in)
		if e := n.metaErr(req); e != 0 {
			return e
		}
	}
	return n.Getattr(ctx, h, out)
}

// metaErr performs one metadata mutation on the daemon and maps its numeric
// errno. A mutation is never reported as success when the daemon failed.
func (n *Node) metaErr(req *proto.FxReq) syscall.Errno {
	resp, err := n.lay.Remote.Do(req)
	if err != nil {
		return errnoFromErr(err)
	}
	return respErrno(resp)
}

// handleGetattr answers a stat from the open descriptor itself.
func (n *Node) handleGetattr(h *handle, out *fuse.AttrOut) syscall.Errno {
	return h.Getattr(context.Background(), out)
}

func (h *handle) Getattr(ctx context.Context, out *fuse.AttrOut) syscall.Errno {
	if h.phantom {
		out.Attr = attrOfRemote(h.base, ino(h.path))
		return 0
	}
	if h.cacheAttrs {
		if h.state != nil && h.state.cacheEpoch() != h.cacheEpoch {
			return syscall.EIO
		}
		out.Attr = attrOfRemote(h.base, remoteIno(h.base, h.path))
		return 0
	}
	if h.fd != nil {
		fi, err := h.fd.Stat()
		if err != nil {
			return errnoFromErr(err)
		}
		attr := hostAttr(fi)
		domain := "host"
		if h.resolver {
			domain = "resolver"
			attr.Mode = proto.SIFREG | attr.Mode&0o7777
			attr.Nlink = 1
		}
		out.Attr = attrOfRemote(attr, identityIno(domain, attr, h.path))
		return 0
	}
	if h.rhandle != 0 {
		resp, err := h.lay.Remote.Do(&proto.FxReq{Op: proto.FxFstat, Handle: h.rhandle})
		if err != nil {
			return errnoFromErr(err)
		}
		if resp == nil {
			return syscall.EIO
		}
		if resp.Errno != 0 {
			return syscall.Errno(resp.Errno)
		}
		if resp.Kind != proto.KStat && resp.Kind != proto.KHandle {
			return syscall.EIO
		}
		out.Attr = attrOfRemote(resp.Attr, remoteIno(resp.Attr, h.path))
		return 0
	}
	return syscall.EBADF
}

// wantTimes reports whether the caller asked to set either timestamp. A
// truncate or chmod arrives through the same call, so the check has to be on the
// time fields alone.
func wantTimes(in *fuse.SetAttrIn) bool {
	_, a := in.GetATime()
	_, m := in.GetMTime()
	return a || m
}

// timesArg encodes exactly the requested times. Unmentioned sides use -1
// (UTIME_OMIT); explicit *_NOW fields share one captured current timestamp.
func timesArg(in *fuse.SetAttrIn) string {
	a, m := int64(-1), int64(-1)
	now := int64(0)
	if in.Valid&(fuse.FATTR_ATIME_NOW|fuse.FATTR_MTIME_NOW) != 0 {
		now = time.Now().UnixNano()
	}
	if in.Valid&fuse.FATTR_ATIME_NOW != 0 {
		a = now
	} else if in.Valid&fuse.FATTR_ATIME != 0 {
		a = time.Unix(int64(in.Atime), int64(in.Atimensec)).UnixNano()
	}
	if in.Valid&fuse.FATTR_MTIME_NOW != 0 {
		m = now
	} else if in.Valid&fuse.FATTR_MTIME != 0 {
		m = time.Unix(int64(in.Mtime), int64(in.Mtimensec)).UnixNano()
	}
	return strconv.FormatInt(a, 10) + "," + strconv.FormatInt(m, 10)
}

// openRemote opens a daemon-side descriptor. It returns the handle, the inode
// number to present for the entry, and a numeric errno.
func (n *Node) openRemote(p string, flags uint32, mode uint32) (*handle, uint64, syscall.Errno) {
	if n.lay.Remote == nil {
		return nil, 0, syscall.EIO
	}
	resp, err := n.lay.Remote.Do(&proto.FxReq{Op: proto.FxOpen, Path: p, Flags: flags, Mode: mode})
	if err != nil {
		return nil, 0, errnoFromErr(err)
	}
	if resp == nil {
		return nil, 0, syscall.EIO
	}
	if resp.Errno != 0 {
		return nil, 0, syscall.Errno(resp.Errno)
	}
	if resp.Kind != proto.KHandle || resp.Handle == 0 {
		return nil, 0, syscall.EIO
	}
	h := &handle{
		rhandle:        resp.Handle,
		path:           p,
		lay:            n.lay,
		appendOnly:     flags&uint32(syscall.O_APPEND) != 0,
		readOnlyOpen:   flags&writeFlags == 0,
		base:           resp.Attr,
		openedCreated:  resp.Created,
		openedVolatile: resp.Volatile,
	}
	return h, remoteIno(resp.Attr, p), 0
}

func (n *Node) Create(ctx context.Context, name string, flags uint32, mode uint32, out *fuse.EntryOut) (child *fs.Inode, fh fs.FileHandle, openFlags uint32, errno syscall.Errno) {
	done := n.observeBegin("create")
	defer func() { done(errno) }()
	p := path.Join(n.currentPath(), name)
	if errno := n.refreshDynamicErrno(p); errno != 0 {
		return nil, nil, 0, errno
	}
	r := n.state.route(p)
	if r.kind == sourceSynthetic {
		if kind(r.attr.Mode) == proto.SIFREG {
			return nil, nil, 0, syscall.EEXIST
		}
		out.Attr = attrOf(proto.SIFREG|mode, 0, ino(p))
		src := backing{kind: sourceSynthetic, attr: proto.Attr{Mode: proto.SIFREG | mode}, readOnly: true}
		return n.newEntry(ctx, p, src, out), &handle{path: p, lay: n.lay, base: src.attr, phantom: true, readOnly: true}, 0, 0
	}
	if r.kind != sourceRemote && r.kind != sourceHost {
		return nil, nil, 0, syscall.EROFS
	}
	if r.kind == sourceHost {
		if r.readOnly {
			return nil, nil, 0, syscall.EROFS
		}
		fd, attr, err := r.tree.create(r.relative, flags, mode, n.state.protected)
		if err != nil {
			return nil, nil, 0, errnoFromErr(err)
		}
		r.tree.includeIfDirectory()
		h := &handle{fd: fd, path: p, lay: n.lay, base: attr, appendOnly: flags&uint32(os.O_APPEND) != 0}
		return n.newEntry(ctx, p, backing{kind: sourceHost, attr: attr, tree: r.tree, readOnly: n.state.protected[[2]uint64{attr.Dev, attr.Ino}]}, out), h, 0, 0
	}
	h, _, errno := n.openRemote(p, flags|uint32(syscall.O_CREAT|syscall.O_NOFOLLOW), mode)
	if errno != 0 {
		return nil, nil, 0, errno
	}
	n.state.forgetPath(p)
	return n.newEntry(ctx, p, backing{kind: sourceRemote, attr: h.base}, out), h, fuse.FOPEN_DIRECT_IO, 0
}

func (n *Node) Mkdir(ctx context.Context, name string, mode uint32, out *fuse.EntryOut) (child *fs.Inode, errno syscall.Errno) {
	done := n.observeBegin("mkdir")
	defer func() { done(errno) }()
	p := path.Join(n.currentPath(), name)
	if errno := n.refreshDynamicErrno(p); errno != 0 {
		return nil, errno
	}
	r := n.state.route(p)
	switch r.kind {
	case sourceSynthetic:
		if kind(r.attr.Mode) == 0 {
			out.Attr = attrOf(proto.SIFDIR|mode, 0, ino(p))
			return n.newEntry(ctx, p, backing{kind: sourceSynthetic, attr: proto.Attr{Mode: proto.SIFDIR | mode}, readOnly: true}, out), 0
		}
		return nil, syscall.EEXIST
	case sourceHost:
		if r.readOnly {
			return nil, syscall.EROFS
		}
		if err := r.tree.ensureParent(r.relative); err != nil {
			return nil, errnoFromErr(err)
		}
		parent, child, err := r.tree.parent(r.relative)
		if err != nil {
			return nil, errnoFromErr(err)
		}
		defer parent.Close()
		// The kernel already applied the caller's umask to the mode it sent here
		// (this mount does not request FUSE_DONT_MASK), so the worker's own
		// umask must not mask it a second time: the caller's bits cannot be
		// restored afterwards, because a chmod by a worker outside the new
		// directory's group and without CAP_FSETID clears the setgid bit the
		// kernel inherited from a shared parent (chmod(2)). mkdirExact creates
		// with a single mask so both the requested mode and the inheritance
		// survive; nothing is written over the result.
		if err := mkdirExact(parent, child, mode); err != nil {
			return nil, errnoFromErr(err)
		}
		host, err := r.tree.lookup(p)
		if err != nil {
			return nil, errnoFromErr(err)
		}
		defer host.close()
		return n.newEntry(ctx, p, backing{kind: sourceHost, attr: host.attr, tree: r.tree}, out), 0
	case sourceUnion, sourceLink, sourceResolver:
		return nil, syscall.EROFS
	}
	if errno := n.metaErr(&proto.FxReq{Op: proto.FxMkdir, Path: p, Mode: mode, Arg: strconv.FormatUint(uint64(mode), 10)}); errno != 0 {
		return nil, errno
	}
	n.state.forgetPath(p)
	attr, _, _, errno := n.remoteStat(p)
	if errno != 0 {
		return nil, errno
	}
	return n.newEntry(ctx, p, backing{kind: sourceRemote, attr: attr}, out), 0
}

func (n *Node) Unlink(ctx context.Context, name string) (errno syscall.Errno) {
	done := n.observeBegin("unlink")
	defer func() { done(errno) }()
	p := path.Join(n.currentPath(), name)
	if errno := n.refreshDynamicErrno(p); errno != 0 {
		return errno
	}
	r := n.state.route(p)
	switch r.kind {
	case sourceHost:
		if r.readOnly {
			return syscall.EROFS
		}
		if errno := n.boundaryErrno(p, r); errno != 0 {
			return errno
		}
		parent, child, err := r.tree.parent(r.relative)
		if err != nil {
			return errnoFromErr(err)
		}
		defer parent.Close()
		if err := unix.Unlinkat(int(parent.Fd()), child, 0); err != nil {
			return errnoFromErr(err)
		}
	case sourceRemote:
		if errno := n.metaErr(&proto.FxReq{Op: proto.FxUnlink, Path: p}); errno != 0 {
			return errno
		}
	default:
		return syscall.EROFS
	}
	if child := n.GetChild(name); child != nil {
		if node, ok := child.Operations().(*Node); ok {
			node.mu.Lock()
			node.path = ""
			node.mu.Unlock()
		}
	}
	n.state.forgetPath(p)
	n.state.forgetTree(p)
	return 0
}

func (n *Node) Rmdir(ctx context.Context, name string) (errno syscall.Errno) {
	done := n.observeBegin("rmdir")
	defer func() { done(errno) }()
	p := path.Join(n.currentPath(), name)
	if errno := n.refreshDynamicErrno(p); errno != 0 {
		return errno
	}
	r := n.state.route(p)
	switch r.kind {
	case sourceHost:
		if r.readOnly {
			return syscall.EROFS
		}
		if errno := n.boundaryErrno(p, r); errno != 0 {
			return errno
		}
		if r.relative == "" && n.state.exactRoots[p] {
			// A pinned literal root is named by its parent: unlinkat(fd, ".",
			// AT_REMOVEDIR) would answer EINVAL instead of the required
			// ENOTEMPTY or success. After removal the declaration stays local and
			// resolves by name so a later mkdir recreates the root here.
			parent, base, err := openRootParent(p)
			if err != nil {
				return errnoFromErr(err)
			}
			if err := unix.Unlinkat(int(parent.Fd()), base, unix.AT_REMOVEDIR); err != nil {
				parent.Close()
				return errnoFromErr(err)
			}
			n.state.convertRootToName(p, r.tree, parent)
		} else {
			parent, child, err := r.tree.parent(r.relative)
			if err != nil {
				return errnoFromErr(err)
			}
			defer parent.Close()
			if err := unix.Unlinkat(int(parent.Fd()), child, unix.AT_REMOVEDIR); err != nil {
				return errnoFromErr(err)
			}
		}
	case sourceRemote:
		if errno := n.metaErr(&proto.FxReq{Op: proto.FxRmdir, Path: p}); errno != 0 {
			return errno
		}
	case sourceSynthetic:
		return 0
	default:
		return syscall.EROFS
	}
	if child := n.GetChild(name); child != nil {
		if node, ok := child.Operations().(*Node); ok {
			node.mu.Lock()
			node.path = ""
			node.mu.Unlock()
		}
	}
	n.state.forgetPath(p)
	n.state.forgetTree(p)
	return 0
}

func (n *Node) Symlink(ctx context.Context, target, name string, out *fuse.EntryOut) (child *fs.Inode, errno syscall.Errno) {
	done := n.observeBegin("symlink")
	defer func() { done(errno) }()
	p := path.Join(n.currentPath(), name)
	if errno := n.refreshDynamicErrno(p); errno != 0 {
		return nil, errno
	}
	r := n.state.route(p)
	attr := proto.Attr{Mode: proto.SIFLNK | 0o777, Size: uint64(len(target))}
	src := backing{kind: sourceRemote, attr: attr, link: target}
	switch r.kind {
	case sourceHost:
		if r.readOnly {
			return nil, syscall.EROFS
		}
		parent, child, err := r.tree.parent(r.relative)
		if err != nil {
			return nil, errnoFromErr(err)
		}
		defer parent.Close()
		if err := unix.Symlinkat(target, int(parent.Fd()), child); err != nil {
			return nil, errnoFromErr(err)
		}
		host, err := r.tree.lookup(p)
		if err != nil {
			return nil, errnoFromErr(err)
		}
		defer host.close()
		src = backing{kind: sourceHost, attr: host.attr, link: host.link, tree: r.tree, readOnly: n.state.protected[[2]uint64{host.attr.Dev, host.attr.Ino}]}
	case sourceRemote:
		if errno := n.metaErr(&proto.FxReq{Op: proto.FxSymlink, Path: p, Arg: target}); errno != 0 {
			return nil, errno
		}
	default:
		return nil, syscall.EROFS
	}
	n.state.forgetPath(p)
	return n.newEntry(ctx, p, src, out), 0
}

func (n *Node) Link(ctx context.Context, target fs.InodeEmbedder, name string, out *fuse.EntryOut) (child *fs.Inode, errno syscall.Errno) {
	done := n.observeBegin("link")
	defer func() { done(errno) }()
	tn, ok := target.EmbeddedInode().Operations().(*Node)
	if !ok {
		return nil, syscall.EPERM
	}
	p := path.Join(n.currentPath(), name)
	if errno := n.refreshDynamicErrno(p); errno != 0 {
		return nil, errno
	}
	r := n.state.route(p)
	switch tn.src.kind {
	case sourceHost:
		if r.kind != sourceHost || r.tree != tn.src.tree || r.readOnly || !tn.src.hostWritable() {
			return nil, syscall.EPERM
		}
		host, owned, errno := tn.hostMetadata()
		if errno != 0 {
			return nil, errno
		}
		if owned {
			defer host.close()
		}
		parent, child, err := r.tree.parent(r.relative)
		if err != nil {
			return nil, errnoFromErr(err)
		}
		defer parent.Close()
		if err := linkHost(host, parent, child); err != nil {
			return nil, errnoFromErr(err)
		}
		attr, errno := tn.pathAttr()
		if errno != 0 {
			return nil, errno
		}
		return n.newEntry(ctx, p, backing{kind: sourceHost, attr: attr, tree: r.tree, readOnly: r.readOnly}, out), 0
	case sourceRemote:
		if r.kind != sourceRemote {
			return nil, syscall.EPERM
		}
		if errno := n.metaErr(&proto.FxReq{Op: proto.FxLink, Path: p, Arg: tn.currentPath()}); errno != 0 {
			return nil, errno
		}
		attr, errno := tn.pathAttr()
		if errno != 0 {
			return nil, errno
		}
		n.state.forgetPath(p)
		return n.newEntry(ctx, p, backing{kind: sourceRemote, attr: attr}, out), 0
	default:
		return nil, syscall.EPERM
	}
}

func (n *Node) Rename(ctx context.Context, name string, newParent fs.InodeEmbedder, newName string, flags uint32) (errno syscall.Errno) {
	done := n.observeBegin("rename")
	defer func() { done(errno) }()
	from := path.Join(n.currentPath(), name)
	target, ok := newParent.EmbeddedInode().Operations().(*Node)
	if !ok {
		return syscall.EPERM
	}
	to := path.Join(target.currentPath(), newName)
	// Both sides are mutations of their own name: a path the configuration
	// declares local must be installed before the routes are compared, or an
	// uninstalled source or target would reach the daemon.
	if errno := n.refreshDynamicErrno(from); errno != 0 {
		return errno
	}
	if errno := n.refreshDynamicErrno(to); errno != 0 {
		return errno
	}
	oldRoute, newRoute := n.state.route(from), n.state.route(to)
	if from != to && n.state.isLiteralRoot(from, oldRoute) {
		return n.renameLiteralRoot(from, to, oldRoute, newRoute, flags)
	}
	if oldRoute.kind != newRoute.kind || oldRoute.kind != sourceRemote && oldRoute.tree != newRoute.tree {
		return syscall.EXDEV
	}
	if flags != 0 {
		return syscall.EINVAL
	}
	switch oldRoute.kind {
	case sourceHost:
		if oldRoute.readOnly || newRoute.readOnly || n.state.isDirectory(from) || n.state.isDirectory(to) ||
			n.boundaryErrno(from, oldRoute) != 0 || n.boundaryErrno(to, newRoute) != 0 {
			return syscall.EROFS
		}
		oldParent, oldName, err := oldRoute.tree.parent(oldRoute.relative)
		if err != nil {
			return errnoFromErr(err)
		}
		defer oldParent.Close()
		newParentFile, newBase, err := newRoute.tree.parent(newRoute.relative)
		if err != nil {
			return errnoFromErr(err)
		}
		defer newParentFile.Close()
		if err := unix.Renameat(int(oldParent.Fd()), oldName, int(newParentFile.Fd()), newBase); err != nil {
			return errnoFromErr(err)
		}
		oldRoute.tree.includeIfDirectory()
		if newRoute.tree != oldRoute.tree {
			newRoute.tree.includeIfDirectory()
		}
	case sourceRemote:
		if errno := n.metaErr(&proto.FxReq{Op: proto.FxRename, Path: from, Arg: to}); errno != 0 {
			return errno
		}
	default:
		return syscall.EROFS
	}
	n.state.forgetTree(from)
	n.state.forgetTree(to)
	n.state.forgetPath(from)
	n.state.forgetPath(to)
	n.repoint(moved(name, from, to))
	return 0
}

// renameLiteralRoot moves one literal local declaration root to another literal
// declaration path. Cross-source, cross-backing or undeclared targets are
// EXDEV; a structural ancestor holding an ownership boundary is EROFS before
// the native rename is attempted; otherwise the host rename result stands and
// both declarations keep answering for their own names.
func (n *Node) renameLiteralRoot(from, to string, oldRoute, newRoute route, flags uint32) syscall.Errno {
	if newRoute.kind != sourceHost || newRoute.tree == nil || !n.state.exactRoots[to] {
		return syscall.EXDEV
	}
	if flags != 0 {
		return syscall.EINVAL
	}
	if oldRoute.readOnly || newRoute.readOnly {
		return syscall.EROFS
	}
	oldParent, oldBase, err := openRootParent(from)
	if err != nil {
		return errnoFromErr(err)
	}
	defer func() {
		if oldParent != nil {
			oldParent.Close()
		}
	}()
	newParent, newBase, err := openRootParent(to)
	if err != nil {
		return errnoFromErr(err)
	}
	defer func() {
		if newParent != nil {
			newParent.Close()
		}
	}()
	oldDev, err := fileDevice(oldParent)
	if err != nil {
		return errnoFromErr(err)
	}
	newDev, err := fileDevice(newParent)
	if err != nil {
		return errnoFromErr(err)
	}
	if oldDev != newDev {
		return syscall.EXDEV
	}
	if n.boundaryErrno(from, oldRoute) != 0 || n.state.hasExclusionBelow(to) || n.state.hasResolverBelow(to) {
		return syscall.EROFS
	}
	if err := unix.Renameat(int(oldParent.Fd()), oldBase, int(newParent.Fd()), newBase); err != nil {
		return errnoFromErr(err)
	}
	if oldRoute.tree.relative == "" {
		n.state.convertRootToName(from, oldRoute.tree, oldParent)
		oldParent = nil
	}
	if newRoute.tree != oldRoute.tree && newRoute.tree.relative == "" {
		n.state.convertRootToName(to, newRoute.tree, newParent)
		newParent = nil
	}
	n.state.forgetTree(from)
	n.state.forgetTree(to)
	n.state.forgetPath(from)
	n.state.forgetPath(to)
	n.repoint(moved(path.Base(from), from, to))
	return 0
}

func fileDevice(f *os.File) (uint64, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return 0, err
	}
	return uint64(st.Dev), nil
}

// boundaryErrno rejects removing or renaming a local directory whose
// descendants include an ownership boundary. The directory on this machine no
// longer holds everything under its name, so moving or unlinking it would
// strand the daemon-owned entries beneath it.
func (n *Node) boundaryErrno(p string, r route) syscall.Errno {
	if r.kind != sourceHost || r.tree == nil || !n.state.hasExclusionBelow(p) && !n.state.hasResolverBelow(p) {
		return 0
	}
	host, owned, err := n.state.resolveHost(p, r)
	if err != nil {
		return 0
	}
	if owned {
		defer host.close()
	}
	attr, err := host.stat()
	if err != nil {
		return 0
	}
	if kind(attr.Mode) == proto.SIFDIR {
		return syscall.EROFS
	}
	return 0
}

func (n *Node) pathAttr() (proto.Attr, syscall.Errno) {
	if n.src.kind == sourceHost {
		host, owned, errno := n.hostMetadata()
		if errno != 0 {
			return proto.Attr{}, errno
		}
		if owned {
			defer host.close()
		}
		attr, err := host.stat()
		if err != nil {
			return proto.Attr{}, errnoFromErr(err)
		}
		return attr, 0
	}
	attr, _, _, errno := n.remoteStat(n.currentPath())
	return attr, errno
}

func (n *Node) repoint(m moveTarget) {
	if child := n.GetChild(m.name); child != nil {
		reanchor(child, m.from, m.to)
	}
}

func reanchor(in *fs.Inode, from, to string) {
	if node, ok := in.Operations().(*Node); ok {
		node.mu.Lock()
		if node.path == from {
			node.path = to
		} else if strings.HasPrefix(node.path, from+"/") {
			node.path = to + strings.TrimPrefix(node.path, from)
		}
		node.mu.Unlock()
	}
	for _, child := range in.Children() {
		reanchor(child, from, to)
	}
}

type moveTarget struct{ name, from, to string }

func moved(name, from, to string) moveTarget { return moveTarget{name, from, to} }

// respErrno maps a daemon reply to an errno, keeping the difference between
// "no such file" and a real failure.
func respErrno(resp *proto.FxResp) syscall.Errno {
	if resp == nil {
		return syscall.EIO
	}
	if resp.Errno != 0 {
		return syscall.Errno(resp.Errno)
	}
	switch resp.Kind {
	case proto.KOk, proto.KStat, proto.KStatfs:
		return 0
	case proto.KNone:
		return syscall.ENOENT
	case proto.KErr:
		return errnoOf(resp.Err)
	}
	return syscall.EIO
}

// errnoFromErr keeps the local name for the shared resolver: a local kernel
// call names its errno, and only an error that carries none is guessed from
// text.
func errnoFromErr(err error) syscall.Errno { return syserrno.Of(err) }

// refreshDynamicErrno re-evaluates runtime local globs before a mutation. A
// path the configuration declares local must not fall through to the daemon
// when the refresh cannot be applied.
func (n *Node) refreshDynamicErrno(p string) syscall.Errno {
	err := n.state.RefreshDynamic(p)
	if err == nil {
		return 0
	}
	if errno := errnoFromErr(err); errno != 0 {
		return errno
	}
	return syscall.EIO
}

// errnoOf is the text-only form, for a daemon reply whose detail string is
// all the transport kept.
func errnoOf(msg string) syscall.Errno { return syserrno.OfText(msg) }

// There is deliberately no whole-file cache here. Every remote read, write,
// stat and fsync is answered by the daemon's own descriptor for the file, so
// there is no local copy that a rename, unlink or external writer could leave
// stale; correctness no longer depends on invalidating a snapshot.

// ino gives a stable identity to structural directories and mount targets.
// Real files instead use their source, device and inode identity, so aliases
// share an inode without colliding with a file on another backend or device.
func ino(p string) uint64 {
	var h uint64 = 1469598103934665603
	for i := range p {
		h ^= uint64(p[i])
		h *= 1099511628211
	}
	if h == 0 {
		return 1
	}
	return h
}

// remoteIno namespaces the daemon device/inode identity independently of host
// and synthetic entries. All hard links to the same daemon inode agree.
func remoteIno(a proto.Attr, p string) uint64 {
	return identityIno("remote", a, p)
}
