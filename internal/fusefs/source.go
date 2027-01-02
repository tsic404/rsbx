package fusefs

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"rsbx/internal/paths"
	"rsbx/internal/proto"
)

type sourceKind uint8

const (
	sourceRemote sourceKind = iota
	sourceHost
	sourceUnion
	sourceSynthetic
	sourceLink
	sourceResolver
)

// backing is chosen by Lookup, never by Getattr or Open. Exact assets pin their
// inode; configuration nodes keep one descriptor root plus the looked-up
// device/inode identity. A pathname replacement is ESTALE, never a source switch.
type backing struct {
	kind     sourceKind
	host     *hostObject
	tree     *localTree
	attr     proto.Attr
	readOnly bool
	link     string
}

type localTree struct {
	prefix   string
	fd       *os.File
	relative string
	readOnly bool
	dynamic  bool
	ignored  bool
	stateMu  sync.Mutex
	state    treeLifecycle
	err      error
}

type treeLifecycle uint8

const (
	treeIncluded treeLifecycle = iota
	treeReserved
	treeDiscarded
)

type treeDiscardOutcome uint8

const (
	discardIncluded treeDiscardOutcome = iota
	discardNow
	discardAlready
)

type reservedRootState uint8

const (
	reservedRootMissing reservedRootState = iota
	reservedRootDirectory
	reservedRootIgnored
)

type asset struct {
	host *hostObject
	err  error
}

type route struct {
	kind     sourceKind
	tree     *localTree
	relative string
	asset    *asset
	readOnly bool
	attr     proto.Attr
	link     string
}

// mountState owns all root descriptors and the still-live host inode pins.
// Descriptor roots make sandbox path strings unambiguous and prevent a link
// inside a configuration tree from redirecting a host operation outside it.
type mountState struct {
	mu           sync.RWMutex
	closed       bool
	objects      map[*hostObject]struct{}
	protected    map[[2]uint64]bool
	trees        []*localTree
	treeByPrefix map[string]*localTree
	assets       map[string]*asset
	directories  map[string]bool
	synthetic    map[string]uint32
	links        map[string]string
	resolvers    map[string]bool
	// activeResolvers are the implicit resolver files that the current rules
	// adjudicate to this machine. They exist as view entries and structural
	// ancestors, even when the client file is currently missing.
	activeResolvers map[string]bool
	children        map[string][]proto.DirEntry
	err             error
	dynamic         []DynamicPattern
	noRefresh       bool
	// beforeReservedClassify pauses a refresh between reading the reserved
	// state and classifying the root so tests can interleave an inclusion.
	beforeReservedClassify func()
	// beforeInstallTree pauses a refresh before opening a tree so tests can
	// interleave a first installation that publishes the same prefix.
	beforeInstallTree func()
	// exclude holds local.exclude_paths rules. A path matched by one at or
	// above the deepest positive rule's depth is answered by the daemon.
	exclude []ExcludePattern
	// positive lists every configured local tree rule with its component
	// depth. Excluded roots stay here: their depth still decides deeper names,
	// and their read-only declaration still covers a re-included path.
	positive         []positiveRule
	positiveByPrefix map[string][]positiveRule
	// excludeByPath and excludeGlobs index s.exclude by exact path and glob so
	// routing does not rescan every rule for every path component.
	excludeByPath map[string]bool
	excludeGlobs  []string
	// globRoots is the set of prefixes the configuration produced by glob
	// expansion. It is the only source of "this root follows its name": a
	// prefix a literal entry names keeps its pinned inode even when a pattern
	// also matches it.
	globRoots map[string]bool
	// exactRoots are the remaining configured prefixes. They pin the inode
	// they were validated against and never become dynamic through a glob that
	// happens to cover them.
	exactRoots map[string]bool
	// ignored records glob prefixes whose current match is not a directory.
	// They are excluded from rule precedence until a real directory appears.
	ignored map[string]bool
	warn    func(string)
	warned  map[string]bool
	retired []*os.File

	// retained holds results the view may answer without the daemon: one entry
	// per sandbox path, and one listing per enumerated directory. Both are read
	// only while connected, so a lost connection turns the next query into an
	// explicit failure instead of a retained answer.
	cacheMu  sync.Mutex
	resolved map[string]retainedResult
	listings map[dirID]retainedListing
	// statfs holds remote capacity results by literal source-side path. Local
	// sources are never stored here, so the daemon side is implicit in the key.
	statfs map[string]statfsRetention
	// dirIDs is the inode each directory path was last confirmed to name, and
	// the request that confirmed it. A child that travelled with a listing is
	// answerable only while its parent path still names the directory the
	// listing was read from, and an answer sent before that confirmation must
	// not put the older identity back.
	dirIDs map[string]dirFact
	// epoch moves forward every time the retained results stop being
	// answerable. A result is published only under the epoch its request was
	// sent in, so a reply delivered just before a disconnect cannot refill what
	// that disconnect dropped.
	epoch uint64
	// seq numbers the requests this view has sent. Replies may arrive out of
	// order, so a fact learned by a later request is not overwritten by a reply
	// to an earlier one.
	seq uint64
	// staleAfter is the highest request number invalidated by a write, watcher
	// event or command. A refresh sent at or before it must not republish a
	// snapshot after the invalidation (C-31).
	staleAfter uint64
	// now is the monotonic clock used for the C-29 capacity window. Tests may
	// replace it to exercise the exact expiry boundary.
	now func() time.Time
	// content is the session-exclusive remote content cache; nil unless the
	// layout configures at least one cache target.
	content *contentCache
	// observe records per-phase FUSE round-trip evidence when enabled.
	observe *fuseObserver
}

// positiveRule is one configured local tree rule. Depth counts path
// components, so a rule's specificity is compared independently of glob text
// length and declaration order.
type positiveRule struct {
	prefix   string
	depth    int
	readOnly bool
	// exact marks a single-file resolver rule. It claims only its own path,
	// never a subtree.
	exact bool
}

// dirFact is an inode identity and the request that confirmed it.
type dirFact struct {
	id  dirID
	seq uint64
}

type retainedResult struct {
	src   backing
	until time.Time
	seq   uint64
	// parent and prefilled mark a child that came with a directory listing:
	// it answers for that directory, not for whichever directory the path
	// names later.
	parent    dirID
	prefilled bool
	// meta marks an entry whose window and byte budget follow C-30 metadata
	// targets instead of the default C-19 one-second window.
	meta bool
}

// dirID is a directory's inode identity. Listings are keyed by it rather than
// by path: a handle answers for the inode it opened, which may have been
// replaced at that path by another directory with its own children.
type dirID struct {
	dev, ino uint64
}

type retainedListing struct {
	ents  []proto.DirEntry
	until time.Time
	seq   uint64
	// at is the name the directory had when the listing was taken, so a change
	// to that name can drop the listing.
	at string
	// meta marks a listing admitted to the metadata cache budget.
	meta bool
}

func metaResolveSize(p string) int64 {
	return int64(len(path.Clean(p)))
}

func metaListingSize(at string, ents []proto.DirEntry) int64 {
	size := int64(len(at))
	for _, entry := range ents {
		size += int64(len(entry.Name))
	}
	return size
}

// dropResolvedLocked removes one retained answer and releases its metadata
// budget share. Callers must hold cacheMu.
func (s *mountState) dropResolvedLocked(p string) {
	held, ok := s.resolved[p]
	if !ok {
		return
	}
	if held.meta {
		s.content.releaseMeta(metaPathKey(p))
	}
	delete(s.resolved, p)
}

// dropListingLocked removes one retained listing and releases its metadata
// budget share. Callers must hold cacheMu.
func (s *mountState) dropListingLocked(id dirID) {
	held, ok := s.listings[id]
	if !ok {
		return
	}
	if held.meta {
		s.content.releaseMeta(metaListingKey(id))
	}
	delete(s.listings, id)
}

type statfsRetention struct {
	value proto.Statfs
	until time.Time
	seq   uint64
}

// sessionWatch is implemented by a Remote that can report remote changes for
// this session's configured cache targets.
type sessionWatch interface {
	SetWatchTargets([]string)
	OnWatch(func([]string))
	OnWatchFailure(func())
}

func newMountState(l *Layout) *mountState {
	s := &mountState{
		objects: map[*hostObject]struct{}{}, assets: map[string]*asset{},
		directories: map[string]bool{"/": true}, synthetic: map[string]uint32{},
		protected: map[[2]uint64]bool{},
		links:     map[string]string{}, children: map[string][]proto.DirEntry{},
		resolvers: map[string]bool{}, activeResolvers: map[string]bool{},
		resolved: map[string]retainedResult{},
		listings: map[dirID]retainedListing{},
		statfs:   map[string]statfsRetention{},
		dirIDs:   map[string]dirFact{},
		now:      time.Now,
		warn:     l.Warn,
		warned:   map[string]bool{},
		ignored:  map[string]bool{},
	}
	s.dynamic = append([]DynamicPattern(nil), l.DynamicLocal...)
	if content, err := compileRemoteCache(l.RemoteCache); err != nil {
		s.setError(err)
	} else {
		s.content = content
	}
	s.observe = newObserverFromEnv()
	for _, ex := range l.ExcludePatterns {
		if !path.IsAbs(ex.Path) {
			s.setError(fmt.Errorf("exclude path %q is not absolute", ex.Path))
			continue
		}
		ex.Path = path.Clean(ex.Path)
		s.exclude = append(s.exclude, ex)
	}
	s.indexExclusions()
	if len(l.GlobRoots) != 0 {
		s.globRoots = make(map[string]bool, len(l.GlobRoots))
		for _, root := range l.GlobRoots {
			if path.IsAbs(root) {
				s.globRoots[path.Clean(root)] = true
			}
		}
	}
	s.noRefresh = l.DisableDynamicRefresh
	var resolverList []string
	addResolver := func(filename string) {
		if !path.IsAbs(filename) {
			s.setError(fmt.Errorf("resolver path %q is not absolute", filename))
			return
		}
		filename = path.Clean(filename)
		if s.resolvers[filename] {
			return
		}
		s.resolvers[filename] = true
		s.positive = append(s.positive, positiveRule{prefix: filename, depth: pathDepth(filename), readOnly: true, exact: true})
		resolverList = append(resolverList, filename)
	}
	for _, filename := range l.ResolverPaths {
		addResolver(filename)
	}
	if resolverLocal, ok := l.Local.(interface{ Resolvers() []string }); ok {
		for _, filename := range resolverLocal.Resolvers() {
			addResolver(filename)
		}
	}
	if l.Local != nil {
		for _, prefix := range l.Local.Roots() {
			if !path.IsAbs(prefix) {
				s.setError(fmt.Errorf("local tree %q is not absolute", prefix))
				continue
			}
			prefix = path.Clean(prefix)
			if !s.globRoots[prefix] {
				if s.exactRoots == nil {
					s.exactRoots = map[string]bool{}
				}
				s.exactRoots[prefix] = true
			}
			readOnly := !l.Local.Writable(prefix)
			s.positive = append(s.positive, positiveRule{prefix: prefix, depth: pathDepth(prefix), readOnly: readOnly})
			if depth, matched := s.exclusionDepth(prefix); matched && depth >= pathDepth(prefix) {
				// The daemon answers this root, so no host descriptor is
				// opened for it. A deeper positive rule is a separate root and
				// is installed on its own.
				continue
			}
			// An exact configuration entry keeps the inode it was validated
			// against: a path replaced after the mount must not redirect the
			// tree. A prefix a glob selected is installed from the pattern's
			// validated anchor instead, because the rule, not the inode it
			// happened to name at allocation, grants it; that root may be
			// deleted and recreated during the same mount.
			//
			// Whether a root is exact cannot be inferred from the glob rules
			// alone: a literal entry may also be covered by a glob, and it must
			// keep the literal semantics. The caller passes which prefixes came
			// from expansion.
			var tree *localTree
			if anchor, anchorResolved, ok := s.globAnchorFor(prefix); ok {
				tree = openDynamicTree(prefix, anchor, anchorResolved, readOnly)
			} else {
				tree = openLocalTree(prefix, readOnly)
			}
			if tree.ignored {
				s.markIgnored(prefix)
				s.reportIgnoredRoot(prefix)
				if tree.fd != nil {
					_ = tree.fd.Close()
				}
				continue
			}
			s.trees = append(s.trees, tree)
			s.setError(tree.err)
			s.addAncestors(prefix)
		}
		sort.Slice(s.trees, func(i, j int) bool { return len(s.trees[i].prefix) > len(s.trees[j].prefix) })
	}
	s.indexRouting()
	for _, filename := range resolverList {
		if local, _ := s.localDecision(filename); local {
			s.activeResolvers[filename] = true
			s.addAncestors(filename)
		}
	}
	for group, filenames := range [][]string{l.ExecPaths, l.RuntimePaths} {
		for _, filename := range filenames {
			if !path.IsAbs(filename) {
				s.setError(fmt.Errorf("host asset %q is not absolute", filename))
				continue
			}
			filename = path.Clean(filename)
			if group == 0 && l.LocalExec != nil && !l.LocalExec(filename) {
				s.setError(fmt.Errorf("executable asset %q is not allowed by the policy", filename))
				continue
			}
			if _, exists := s.assets[filename]; exists {
				continue
			}
			host, err := openHostAsset(filename)
			if host != nil {
				s.track(host)
				s.protected[[2]uint64{host.attr.Dev, host.attr.Ino}] = true
			}
			s.assets[filename] = &asset{host: host, err: err}
			s.setError(err)
			s.addAncestors(filename)
		}
	}
	for directory := range l.HostDirs {
		if path.IsAbs(directory) {
			clean := path.Clean(directory)
			if s.exactRoots[clean] && !s.hasLocalDescendant(clean) && !s.hasExclusionBelow(clean) && !s.hasResolverBelow(clean) {
				if depth, matched := s.exclusionDepth(clean); matched && depth >= pathDepth(clean) {
					continue
				}
			}
			s.directories[clean] = true
		}
	}
	for _, directory := range l.Synthetic {
		if path.IsAbs(directory) {
			directory = path.Clean(directory)
			s.synthetic[directory] = proto.SIFDIR | 0o755
			s.addAncestors(directory)
		}
	}
	for _, filename := range l.SyntheticFiles {
		if path.IsAbs(filename) {
			filename = path.Clean(filename)
			s.synthetic[filename] = proto.SIFREG | 0o600
			s.addAncestors(filename)
		}
	}
	for filename, target := range l.SystemLinks {
		if path.IsAbs(filename) {
			s.links[path.Clean(filename)] = target
			s.addAncestors(filename)
		}
	}
	for filename, asset := range s.assets {
		if asset.err == nil && kind(asset.host.attr.Mode) == proto.SIFLNK {
			if _, exists := s.assets[asset.host.link]; !exists {
				asset.err = fmt.Errorf("asset alias %q points outside the compiled snapshot to %q", filename, asset.host.link)
				s.setError(asset.err)
			}
		}
	}
	s.compileChildren()
	return s
}

func (s *mountState) setError(err error) {
	if err != nil && s.err == nil {
		s.err = err
	}
}

func (s *mountState) indexExclusions() {
	s.excludeByPath = make(map[string]bool, len(s.exclude))
	for _, rule := range s.exclude {
		if rule.Glob {
			s.excludeGlobs = append(s.excludeGlobs, rule.Path)
		} else {
			s.excludeByPath[rule.Path] = true
		}
	}
}

func (s *mountState) indexRouting() {
	if len(s.trees) != 0 {
		s.treeByPrefix = make(map[string]*localTree, len(s.trees))
		for _, tree := range s.trees {
			s.treeByPrefix[tree.prefix] = tree
		}
	}
	s.positiveByPrefix = make(map[string][]positiveRule, len(s.positive))
	for _, rule := range s.positive {
		s.positiveByPrefix[rule.prefix] = append(s.positiveByPrefix[rule.prefix], rule)
	}
}

func (s *mountState) indexTreeLocked(tree *localTree) {
	if s.treeByPrefix == nil {
		s.treeByPrefix = make(map[string]*localTree, len(s.trees)+1)
		for _, existing := range s.trees {
			s.treeByPrefix[existing.prefix] = existing
		}
	}
	s.treeByPrefix[tree.prefix] = tree
}

func (s *mountState) addAncestors(filename string) {
	for directory := path.Dir(filename); ; directory = path.Dir(directory) {
		s.directories[directory] = true
		if directory == "/" {
			return
		}
	}
}

func (s *mountState) hasTree(prefix string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.treeByPrefix != nil {
		_, exists := s.treeByPrefix[prefix]
		return exists
	}
	for i := range s.trees {
		if s.trees[i].prefix == prefix {
			return true
		}
	}
	return false
}

func (s *mountState) hasLocalDescendant(prefix string) bool {
	for _, tree := range s.trees {
		if strings.HasPrefix(tree.prefix, prefix+"/") {
			return true
		}
	}
	return false
}

func (s *mountState) treeFor(prefix string) (*localTree, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.treeByPrefix != nil {
		tree, exists := s.treeByPrefix[prefix]
		return tree, exists
	}
	for i := range s.trees {
		if s.trees[i].prefix == prefix {
			return s.trees[i], true
		}
	}
	return nil, false
}

func (s *mountState) markIgnored(prefix string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.markIgnoredLocked(prefix)
}

func (s *mountState) markIgnoredLocked(prefix string) {
	if s.ignored == nil {
		s.ignored = map[string]bool{}
	}
	s.ignored[prefix] = true
}

func (s *mountState) discardReservedTree(tree *localTree, prefix string) treeDiscardOutcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.discardReservedTreeLocked(tree, prefix)
}

func (s *mountState) discardReservedTreeLocked(tree *localTree, prefix string) treeDiscardOutcome {
	outcome := tree.discardReserved()
	if outcome != discardNow {
		return outcome
	}
	s.markIgnoredLocked(prefix)
	for i := range s.trees {
		if s.trees[i] != tree {
			continue
		}
		s.trees = append(s.trees[:i], s.trees[i+1:]...)
		delete(s.treeByPrefix, tree.prefix)
		if tree.fd != nil {
			s.retired = append(s.retired, tree.fd)
		}
		s.compileChildren()
		break
	}
	return outcome
}

func (s *mountState) dropPrefixCache(prefix string) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	for name := range s.resolved {
		if name == prefix || strings.HasPrefix(name, prefix+"/") {
			s.dropResolvedLocked(name)
		}
	}
	for name := range s.dirIDs {
		if name == prefix || strings.HasPrefix(name, prefix+"/") {
			delete(s.dirIDs, name)
		}
	}
	for id, held := range s.listings {
		if held.at == prefix || strings.HasPrefix(held.at, prefix+"/") {
			s.dropListingLocked(id)
		}
	}
}

// commitIgnoredTree publishes a non-directory glob match only when no tree for
// the prefix has been published. A refresh that opened the root after another
// refresh already included it must not mark the prefix ignored or warn.
func (s *mountState) commitIgnoredTree(tree *localTree) (bool, error) {
	prefix := tree.prefix
	s.mu.Lock()
	var existing *localTree
	for _, published := range s.trees {
		if published.prefix == prefix {
			existing = published
			break
		}
	}
	if existing == nil {
		s.markIgnoredLocked(prefix)
		s.mu.Unlock()
		s.reportIgnoredRoot(prefix)
		return false, nil
	}
	reservation := existing.reservation()
	if reservation != treeReserved {
		s.mu.Unlock()
		return reservation == treeIncluded, nil
	}
	outcome := s.discardReservedTreeLocked(existing, prefix)
	s.mu.Unlock()
	if outcome != discardNow {
		return outcome == discardIncluded, nil
	}
	s.dropPrefixCache(prefix)
	s.reportIgnoredRoot(prefix)
	return false, nil
}

// installTree adds one local tree pinned from the pattern's authorized anchor.
// It creates nothing: a lookup of a missing dynamic root must report ENOENT and
// leave both machines untouched, and the first explicit mkdir must be the
// operation that creates the directory with the caller's mode. The tree keeps
// the nearest existing directory pinned together with the missing suffix, so
// later creates walk it one constrained component at a time.
//
// anchorResolved is the boundary validated before the mount started. When it is
// present the worker pins from it without re-resolving the configured anchor
// through this machine's symlinks, so an alias planted after validation cannot
// move the authorized boundary.
//
// A published tree's permission is a property of the rule that selected it and
// never changes afterwards: the rule set is fixed when the mount is built, so
// the same prefix always resolves to the same value, and a reader that already
// holds the tree through route() must never observe it being rewritten. A
// failed open is not registered either, so a later lookup re-evaluates the
// rule instead of remembering a transient failure.

// openDynamicTree opens a tree a glob selected, pinning from the pattern's
// validated anchor and walking to the root one component at a time. The root
// itself stays a name in relative: deleting it makes a lookup ENOENT instead of
// answering from the deleted inode, rmdir removes the name, and an explicit
// mkdir can rebuild it. A root that existed when the session was allocated and
// one installed later take this same path, so both behave the same.
//
// installTree keeps this as the single opener: allocation-time expansion and
// runtime refresh must not diverge on how much authorization the anchor grants
// or on whether a symlink may redirect it.
func openDynamicTree(prefix, anchor, anchorResolved string, readOnly bool) *localTree {
	if !path.IsAbs(prefix) {
		return &localTree{prefix: prefix, readOnly: readOnly, dynamic: true, err: fmt.Errorf("local tree %q is not absolute", prefix)}
	}
	prefix = path.Clean(prefix)
	tree := &localTree{prefix: prefix, readOnly: readOnly, dynamic: true}
	if !path.IsAbs(anchor) {
		tree.err = fmt.Errorf("local tree %q has no absolute anchor", prefix)
		return tree
	}
	anchor = path.Clean(anchor)
	pinRoot := anchor
	pinFromResolved := false
	if anchorResolved != "" {
		if !path.IsAbs(anchorResolved) {
			tree.err = fmt.Errorf("local tree %q has no absolute resolved anchor", prefix)
			return tree
		}
		pinRoot = path.Clean(anchorResolved)
		pinFromResolved = true
	}
	var realAnchor, anchorTail string
	var err error
	if pinFromResolved {
		realAnchor, anchorTail, err = pinResolvedAnchor(pinRoot)
	} else {
		realAnchor, anchorTail, err = pinAnchor(pinRoot)
	}
	if err != nil {
		tree.err = fmt.Errorf("local tree %q: resolve anchor %s: %w", prefix, anchor, err)
		return tree
	}
	relative, err := filepath.Rel(anchor, prefix)
	if err != nil || relative == ".." || strings.HasPrefix(relative, "../") {
		if err == nil {
			err = syscall.EPERM
		}
		tree.err = fmt.Errorf("local tree %q is outside its anchor %s: %w", prefix, anchor, err)
		return tree
	}
	if relative != "." && relative != "" {
		anchorTail = path.Join(anchorTail, relative)
	}
	return openLocalTreeRelative(realAnchor, anchorTail, prefix, readOnly)
}

func (s *mountState) installTree(prefix, anchor, anchorResolved string, readOnly bool) (bool, error) {
	if s.beforeInstallTree != nil {
		s.beforeInstallTree()
	}
	tree := openDynamicTree(prefix, anchor, anchorResolved, readOnly)
	if tree.ignored {
		return s.commitIgnoredTree(tree)
	}
	if tree.err != nil {
		return false, tree.err
	}
	prefix = tree.prefix

	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.trees {
		if s.trees[i].prefix == prefix {
			if tree.fd != nil {
				_ = tree.fd.Close()
			}
			delete(s.ignored, prefix)
			return true, nil
		}
	}
	s.trees = append(s.trees, tree)
	s.indexTreeLocked(tree)
	delete(s.ignored, prefix)
	s.addAncestors(prefix)
	sort.Slice(s.trees, func(i, j int) bool { return len(s.trees[i].prefix) > len(s.trees[j].prefix) })
	s.compileChildren()
	return true, nil
}

// reportIgnoredRoot emits one warning per rule and matched path. A later
// lookup of the same non-directory re-evaluates the rule but must not repeat
// the diagnostic on every path access.
func (s *mountState) reportIgnoredRoot(prefix string) {
	if s.warn == nil {
		return
	}
	var fresh []string
	s.mu.Lock()
	if s.warned == nil {
		s.warned = map[string]bool{}
	}
	for _, pat := range s.dynamic {
		if hit, err := path.Match(pat.Glob, prefix); err != nil || !hit {
			continue
		}
		message := paths.NonDirectoryGlobWarning(pat.Glob, prefix)
		if s.warned[message] {
			continue
		}
		s.warned[message] = true
		fresh = append(fresh, message)
	}
	s.mu.Unlock()
	for _, message := range fresh {
		s.warn(message)
	}
}

// pinAnchor resolves the longest existing prefix of anchor through this
// machine's symlinks and returns it together with the components that do not
// exist yet. The caller pins the returned directory and walks the tail one
// component at a time with O_NOFOLLOW, so a symlink that appears later in the
// tail is an error instead of extra local authorization.
func pinAnchor(anchor string) (string, string, error) {
	var tail []string
	for current := anchor; ; {
		real, err := filepath.EvalSymlinks(current)
		if err == nil {
			parts := make([]string, 0, len(tail))
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(real), path.Join(parts...), nil
		}
		if !os.IsNotExist(err) {
			return "", "", err
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", "", err
		}
		tail = append(tail, filepath.Base(current))
		current = parent
	}
}

// pinResolvedAnchor pins a boundary that was already resolved and validated at
// session setup. It never calls EvalSymlinks on the configured anchor: the
// validated boundary is the authority, and re-resolving a path that may have
// moved could authorize a directory that was never checked.
func pinResolvedAnchor(anchor string) (string, string, error) {
	if !path.IsAbs(anchor) {
		return "", "", syscall.EPERM
	}
	anchor = filepath.Clean(anchor)
	var tail []string
	for current := anchor; ; {
		dir, err := pinHostDirectoryPath(current)
		if err == nil {
			_ = dir.Close()
			parts := make([]string, 0, len(tail))
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(current), path.Join(parts...), nil
		}
		if !errors.Is(err, syscall.ENOENT) && !errors.Is(err, os.ErrNotExist) {
			return "", "", err
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", "", err
		}
		tail = append(tail, filepath.Base(current))
		current = parent
	}
}

func (s *mountState) dynamicTreeFor(p string) (prefix, anchor, anchorResolved string, readOnly, ok bool) {
	if len(s.dynamic) == 0 || !strings.HasPrefix(p, "/") {
		return "", "", "", false, false
	}
	candidate := path.Clean(p)
	for {
		matched := false
		ro := false
		selectedAnchor := ""
		selectedResolved := ""
		for _, pat := range s.dynamic {
			globAnchor := pat.Anchor
			if globAnchor == "" {
				globAnchor = patternAnchor(pat.Glob)
			}
			hit, err := path.Match(pat.Glob, candidate)
			if err == nil && hit {
				matched = true
				ro = ro || pat.ReadOnly
				if len(globAnchor) > len(selectedAnchor) {
					selectedAnchor = globAnchor
					selectedResolved = pat.AnchorResolved
				}
			}
		}
		if matched {
			return candidate, selectedAnchor, selectedResolved, ro, true
		}
		if candidate == "/" {
			return "", "", "", false, false
		}
		candidate = path.Dir(candidate)
	}
}

// isDynamicRoot reports whether p is a name a configured glob selects and no
// literal entry declares. Only such a name follows its directory entry: it can
// be deleted and created again during the session, and the new inode is what
// the rule covers.
//
// A name a literal entry also declares is not dynamic, even when a pattern
// matches it: the literal entry was validated against one directory and keeps
// serving that inode. That case cannot be decided from the pattern alone, which
// is why exactRoots is passed in rather than inferred here.
func (s *mountState) isDynamicRoot(p string) bool {
	p = path.Clean(p)
	if s.exactRoots[p] {
		return false
	}
	match, _, _, _, ok := s.dynamicTreeFor(p)
	return ok && match == p
}

// globAnchorFor returns the validated boundary of the pattern that selected
// prefix. It is consulted only for a prefix in globRoots, so a literal entry
// that a pattern also matches never loses its pinned inode.
func (s *mountState) globAnchorFor(prefix string) (anchor, anchorResolved string, ok bool) {
	if !s.isDynamicRoot(prefix) {
		return "", "", false
	}
	match, anchor, anchorResolved, _, ok := s.dynamicTreeFor(prefix)
	if !ok || match != prefix {
		// The pattern's nearest matching ancestor is this very root, so the
		// pattern must match it exactly; anything else is a programming error
		// rather than a reason to pick a different boundary.
		return "", "", false
	}
	return anchor, anchorResolved, true
}

func patternAnchor(glob string) string {
	i := strings.IndexAny(glob, "*?[")
	if i < 0 {
		return path.Dir(glob)
	}
	prefix := glob[:i]
	if strings.HasSuffix(prefix, "/") {
		return path.Clean(prefix)
	}
	return path.Dir(prefix)
}

// pathDepth counts the components of a cleaned absolute path. The root has
// depth zero. Comparing depth instead of string length or declaration order
// measures how specific a rule is.
func pathDepth(p string) int {
	p = path.Clean(p)
	if p == "/" || p == "." || p == "" {
		return 0
	}
	return strings.Count(p, "/")
}

func coversPath(prefix, filename string) bool {
	if prefix == "/" {
		return strings.HasPrefix(filename, "/")
	}
	return filename == prefix || strings.HasPrefix(filename, prefix+"/")
}

// exclusionDepth reports the depth of the deepest exclusion matching p or one
// of its ancestors. The second result separates "no exclusion matched" from a
// match at the root, which also has depth zero.
func (s *mountState) exclusionDepth(p string) (int, bool) {
	if len(s.exclude) == 0 || !strings.HasPrefix(p, "/") {
		return 0, false
	}
	candidate := path.Clean(p)
	for {
		if s.excludeByPath[candidate] {
			return pathDepth(candidate), true
		}
		for _, glob := range s.excludeGlobs {
			if hit, err := path.Match(glob, candidate); err == nil && hit {
				return pathDepth(candidate), true
			}
		}
		if candidate == "/" {
			return 0, false
		}
		candidate = path.Dir(candidate)
	}
}

// positiveFor returns the deepest positive rule covering p and whether a
// covering positive rule at that depth is read-only. Configured roots are used
// rather than installed trees, so an excluded root still competes by depth and
// its read-only declaration still covers a deeper re-included path.
func (s *mountState) positiveFor(p string) (depth int, readOnly, ok bool) {
	depth, readOnly, ok = s.coveringTree(p)
	if pd, pr, pok := s.coveringPositive(p); pok {
		if !ok || pd > depth {
			depth, readOnly, ok = pd, pr, true
		} else if pd == depth {
			readOnly = readOnly || pr
		}
	}
	if prefix, _, _, ro, dynOK := s.dynamicTreeFor(p); dynOK && !s.ignored[prefix] {
		d := pathDepth(prefix)
		if !ok || d > depth {
			depth, readOnly, ok = d, ro, true
		} else if d == depth {
			readOnly = readOnly || ro
		}
	}
	return depth, readOnly, ok
}

func (s *mountState) coveringTree(p string) (depth int, readOnly, ok bool) {
	if s.treeByPrefix == nil {
		for _, tree := range s.trees {
			if s.ignored[tree.prefix] || !coversPath(tree.prefix, p) {
				continue
			}
			d := pathDepth(tree.prefix)
			if !ok || d > depth {
				depth, readOnly, ok = d, tree.readOnly, true
			} else if d == depth {
				readOnly = readOnly || tree.readOnly
			}
		}
		return depth, readOnly, ok
	}
	candidate := p
	for {
		if tree, exists := s.treeByPrefix[candidate]; exists && !s.ignored[candidate] {
			return pathDepth(candidate), tree.readOnly, true
		}
		if candidate == "/" || candidate == "." || candidate == "" {
			return 0, false, false
		}
		candidate = path.Dir(candidate)
	}
}

func (s *mountState) coveringPositive(p string) (depth int, readOnly, ok bool) {
	candidate := p
	for {
		for _, rule := range s.positiveByPrefix[candidate] {
			if rule.exact {
				if p != rule.prefix {
					continue
				}
			} else if s.ignored[rule.prefix] {
				continue
			}
			if !ok || rule.depth > depth {
				depth, readOnly, ok = rule.depth, rule.readOnly, true
			} else if rule.depth == depth {
				readOnly = readOnly || rule.readOnly
			}
		}
		if ok {
			return depth, readOnly, true
		}
		if candidate == "/" || candidate == "." || candidate == "" {
			return 0, false, false
		}
		candidate = path.Dir(candidate)
	}
}

// anyReadOnly reports whether any configured read-only local rule covers p,
// including rules that lost to an exclusion: a path a deeper rule brings back
// to this machine stays read-only when a read-only declaration covers it.
func (s *mountState) anyReadOnly(p string) bool {
	candidate := p
	for {
		for _, rule := range s.positiveByPrefix[candidate] {
			if !rule.readOnly {
				continue
			}
			if rule.exact {
				if p == rule.prefix {
					return true
				}
				continue
			}
			if !s.ignored[rule.prefix] && coversPath(rule.prefix, p) {
				return true
			}
		}
		if candidate == "/" || candidate == "." || candidate == "" {
			break
		}
		candidate = path.Dir(candidate)
	}
	for _, pat := range s.dynamic {
		if !pat.ReadOnly {
			continue
		}
		candidate := path.Clean(p)
		for {
			if hit, err := path.Match(pat.Glob, candidate); err == nil && hit {
				if !s.ignored[candidate] {
					return true
				}
			}
			if candidate == "/" {
				break
			}
			candidate = path.Dir(candidate)
		}
	}
	return false
}

// localDecision reports whether the local rules claim p and, when an exclusion
// also applies, which side wins. An exception only carves paths out of local
// trees: without a positive match the daemon answered anyway. At equal depth
// the exception wins; a deeper positive rule brings the path back.
func (s *mountState) localDecision(p string) (local, readOnly bool) {
	depth, ro, ok := s.positiveFor(p)
	if !ok {
		return false, false
	}
	exc, excluded := s.exclusionDepth(p)
	if excluded && exc >= depth {
		return false, false
	}
	if excluded && s.anyReadOnly(p) {
		ro = true
	}
	return true, ro
}

// hasExclusionBelow reports whether an exclusion can match a path strictly
// below p. A host directory whose descendants include an ownership boundary
// cannot be removed or renamed, and its listing must merge the daemon's
// entries with the local ones.
func (s *mountState) hasExclusionBelow(p string) bool {
	if len(s.exclude) == 0 || !strings.HasPrefix(p, "/") {
		return false
	}
	p = path.Clean(p)
	for i := range s.exclude {
		rule := &s.exclude[i]
		if rule.Glob {
			pat := paths.Pattern{Glob: rule.Path, Anchor: rule.Anchor, AnchorResolved: rule.AnchorResolved}
			if pat.MayMatchBelow(p) {
				return true
			}
			continue
		}
		if p == "/" {
			if rule.Path != "/" {
				return true
			}
			continue
		}
		if strings.HasPrefix(rule.Path, p+"/") {
			return true
		}
	}
	return false
}

// hasResolverBelow reports whether an active implicit resolver file lives
// strictly below p. Like an exclusion, such a file makes p a structural
// ancestor whose contents the view arbitrates per child, so p cannot be
// removed, renamed or replaced as a unit.
func (s *mountState) hasResolverBelow(p string) bool {
	p = path.Clean(p)
	for filename := range s.activeResolvers {
		if p == "/" {
			return true
		}
		if strings.HasPrefix(filename, p+"/") {
			return true
		}
	}
	return false
}

// RefreshDynamicMatched installs any configured glob match for p and reports
// whether a rule covered the path. It is cheap when no glob covers the path or
// the tree is already present. The change affects later lookups; stale retained
// answers for the new local prefix are dropped so the next lookup consults the
// fresh route.
//
// A matched rule that cannot be applied is an error, and the caller must answer
// from this machine rather than fall back to the daemon: remote content under a
// name this machine's configuration claims would move the path across the
// boundary. Because a failed open leaves no tree registered, a later call
// re-evaluates the rule, so an anchor that appears late is still picked up.
//
// It never creates directories on this machine. A pure lookup of a declared
// local path that does not exist must still report ENOENT; only an explicit
// mkdir/create reaches install and the constrained ensureParent walk.
func (s *mountState) RefreshDynamicMatched(p string) (bool, error) {
	if s.noRefresh {
		return false, nil
	}
	prefix, anchor, anchorResolved, readOnly, ok := s.dynamicTreeFor(p)
	if !ok {
		return false, nil
	}
	if tree, exists := s.treeFor(prefix); exists {
		switch tree.reservation() {
		case treeIncluded:
			return true, nil
		case treeDiscarded:
			return false, nil
		}
		if s.beforeReservedClassify != nil {
			s.beforeReservedClassify()
		}
		state, err := tree.classifyReserved()
		if err != nil {
			return true, err
		}
		switch state {
		case reservedRootMissing:
			return true, nil
		case reservedRootDirectory:
			return tree.markIncluded(), nil
		case reservedRootIgnored:
			switch s.discardReservedTree(tree, prefix) {
			case discardIncluded:
				return true, nil
			case discardAlready:
				return false, nil
			}
			s.reportIgnoredRoot(prefix)
			s.dropPrefixCache(prefix)
			return false, nil
		}
	}
	if s.exactRoots[prefix] {
		// A literal entry is never installed from the pattern: its tree was
		// opened at allocation and keeps that inode. Without one, the rule it
		// also happens to match does not get to create a second tree.
		return true, nil
	}
	if depth, matched := s.exclusionDepth(prefix); matched && depth >= pathDepth(prefix) {
		// A newly matched root the daemon owns must not be opened on this
		// machine first: an exception applies before any tree is installed.
		return true, nil
	}
	installed, err := s.installTree(prefix, anchor, anchorResolved, readOnly)
	if err != nil {
		return true, err
	}
	if !installed {
		return false, nil
	}
	s.dropPrefixCache(prefix)
	return true, nil
}

// RefreshDynamic is the error-only form, for mutations that already refuse
// every failure.
func (s *mountState) RefreshDynamic(p string) error {
	_, err := s.RefreshDynamicMatched(p)
	return err
}
func (s *mountState) compileChildren() {
	entries := map[string]map[string]uint32{}
	add := func(filename string, mode uint32) {
		if filename == "/" {
			return
		}
		parent := path.Dir(filename)
		if entries[parent] == nil {
			entries[parent] = map[string]uint32{}
		}
		entries[parent][path.Base(filename)] = mode
	}
	for directory := range s.directories {
		add(directory, proto.SIFDIR|0o555)
	}
	for filename := range s.links {
		add(filename, proto.SIFLNK|0o777)
	}
	for _, tree := range s.trees {
		mode := uint32(proto.SIFDIR | 0o755)
		if tree.fd != nil {
			if host, err := tree.lookup(tree.prefix); err == nil {
				mode = host.attr.Mode
				host.close()
			}
		}
		add(tree.prefix, mode)
	}
	for filename, asset := range s.assets {
		if asset.host != nil {
			add(filename, asset.host.attr.Mode)
		}
	}
	for filename, mode := range s.synthetic {
		add(filename, mode)
	}
	for filename := range s.activeResolvers {
		add(filename, proto.SIFREG|0o444)
	}
	for parent, names := range entries {
		children := make([]proto.DirEntry, 0, len(names))
		for name, mode := range names {
			children = append(children, proto.DirEntry{Name: name, Mode: mode})
		}
		sort.Slice(children, func(i, j int) bool { return children[i].Name < children[j].Name })
		s.children[parent] = children
	}
}

func (s *mountState) route(filename string) route {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if asset, exists := s.assets[filename]; exists {
		return route{kind: sourceHost, asset: asset, readOnly: true}
	}
	if mode, exists := s.synthetic[filename]; exists {
		return route{kind: sourceSynthetic, attr: proto.Attr{Mode: mode}, readOnly: true}
	}
	if s.activeResolvers[filename] {
		return route{kind: sourceResolver, readOnly: true}
	}
	// The deepest local tree is only a candidate: an exclusion can hand the
	// name back to the daemon, while a deeper positive rule restores it.
	local, readOnly := s.localDecision(filename)
	if local {
		if tree, exists := s.coveringTreeLocked(filename); exists {
			relative := strings.TrimPrefix(strings.TrimPrefix(filename, tree.prefix), "/")
			return route{kind: sourceHost, tree: tree, relative: path.Join(tree.relative, relative), readOnly: readOnly}
		}
	}
	if target, exists := s.links[filename]; exists {
		return route{kind: sourceLink, link: target, attr: proto.Attr{Mode: proto.SIFLNK | 0o777, Size: uint64(len(target))}, readOnly: true}
	}
	if s.directories[filename] {
		return route{kind: sourceUnion, attr: proto.Attr{Mode: proto.SIFDIR | 0o555}, readOnly: true}
	}
	for directory, mode := range s.synthetic {
		if kind(mode) == proto.SIFDIR && strings.HasPrefix(filename, directory+"/") {
			return route{kind: sourceSynthetic, readOnly: true}
		}
	}
	return route{kind: sourceRemote}
}

func (s *mountState) coveringTreeLocked(filename string) (*localTree, bool) {
	if s.treeByPrefix != nil {
		for candidate := filename; ; {
			if tree, exists := s.treeByPrefix[candidate]; exists {
				return tree, true
			}
			if candidate == "/" || candidate == "." || candidate == "" {
				break
			}
			candidate = path.Dir(candidate)
		}
		if tree, exists := s.treeByPrefix["/"]; exists {
			return tree, true
		}
		return nil, false
	}
	for _, tree := range s.trees {
		if filename == tree.prefix || strings.HasPrefix(filename, tree.prefix+"/") || tree.prefix == "/" {
			return tree, true
		}
	}
	return nil, false
}

// overlayView is what a directory listing takes from this view rather than from
// the daemon: the entries whose backing exists right now, and the names the
// configuration claims as local even when that backing is currently missing.
// A missing local name stays local, because route() sends its lookup to the
// local tree; listing the daemon's same-named entry would advertise a name that
// cannot be opened, and a stale compile-time overlay would do the same after a
// delete. Present host entries carry their current attributes, not the mode the
// tree had when it was compiled.
//
// candidates are names the daemon listed at p. A dynamic glob may cover a name
// before any lookup installed its tree, so the compiled children map does not
// know about it yet; checking the candidates keeps enumeration consistent with
// lookup without scanning ancestors that cannot be reached through this path.
type overlayView struct {
	entries []proto.DirEntry
	shadow  map[string]bool
}

func (s *mountState) overlayView(p string, candidates []proto.DirEntry) overlayView {
	s.mu.RLock()
	declared := append([]proto.DirEntry(nil), s.children[p]...)
	hasGlob := len(s.dynamic) != 0
	s.mu.RUnlock()
	if len(declared) == 0 && !hasGlob {
		// Nothing this view declares below p and no glob can claim a name
		// there, so the daemon's listing is the whole answer and the caller can
		// serve it without building a shadow set over every name.
		return overlayView{}
	}
	view := overlayView{
		entries: make([]proto.DirEntry, 0, len(declared)),
		shadow:  make(map[string]bool, len(declared)+len(candidates)),
	}
	candidatesPresent := make(map[string]bool, len(candidates))
	for _, candidate := range candidates {
		candidatesPresent[candidate.Name] = true
	}
	seen := make(map[string]bool, len(declared)+len(candidates))
	addLocal := func(name string) {
		if seen[name] {
			return
		}
		seen[name] = true
		child := path.Join(p, name)
		r := s.route(child)
		if r.kind != sourceHost || r.tree == nil {
			return
		}
		view.shadow[name] = true
		host, owned, err := s.resolveHost(child, r)
		if err != nil {
			return
		}
		attr, err := host.stat()
		if owned {
			host.close()
		}
		if err != nil {
			return
		}
		view.entries = append(view.entries, proto.DirEntry{Name: name, Mode: attr.Mode})
	}

	for _, entry := range declared {
		child := path.Join(p, entry.Name)
		ignoredDynamic := false
		if !s.noRefresh && s.isDynamicRoot(child) {
			matched, err := s.RefreshDynamicMatched(child)
			if err != nil {
				view.shadow[entry.Name] = true
				seen[entry.Name] = true
				continue
			}
			ignoredDynamic = !matched
		}
		r := s.route(child)
		if ignoredDynamic && r.kind == sourceRemote {
			continue
		}
		if r.kind == sourceResolver {
			// The client-side resolver file is authoritative for its own name.
			// Its target is resolved fresh, and a missing or unresolvable entry
			// is shadowed rather than falling back to the daemon's name.
			view.shadow[entry.Name] = true
			seen[entry.Name] = true
			attr, errno := resolverStat(child)
			if errno != 0 {
				continue
			}
			entry.Mode = attr.Mode
		} else if r.kind == sourceHost && r.tree != nil {
			// Only a host-tree entry can appear or disappear during a mount.
			// Exact assets are compiled once and keep their snapshotted mode,
			// so statting every one of them on each listing would buy nothing.
			view.shadow[entry.Name] = true
			host, owned, err := s.resolveHost(child, r)
			if err != nil {
				seen[entry.Name] = true
				continue
			}
			attr, err := host.stat()
			if owned {
				host.close()
			}
			if err != nil {
				seen[entry.Name] = true
				continue
			}
			entry.Mode = attr.Mode
		} else if r.kind == sourceUnion && candidatesPresent[entry.Name] {
			// The daemon answers an excluded name itself; its entry carries
			// the attributes of the owning side, so the structural union
			// directory must not replace it.
			seen[entry.Name] = true
			continue
		}
		seen[entry.Name] = true
		view.entries = append(view.entries, entry)
	}

	for _, candidate := range candidates {
		name := candidate.Name
		if seen[name] || name == "" || name == "." || name == ".." {
			continue
		}
		child := path.Join(p, name)
		if !s.isDynamicRoot(child) {
			continue
		}
		// A dynamic rule owns this name. With refresh disabled the test hook
		// keeps the daemon view authoritative, matching the production
		// "no runtime refresh" mode; otherwise resolve ownership the same way
		// Lookup does and shadow the daemon name when local backing is absent.
		if s.noRefresh {
			seen[name] = true
			continue
		}
		if _, err := s.RefreshDynamicMatched(child); err != nil {
			view.shadow[name] = true
			seen[name] = true
			continue
		}
		addLocal(name)
	}
	return view
}

func (s *mountState) isDirectory(p string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.directories[p]
}

// resolverStat resolves an implicit resolver file on this machine. The entry
// itself anchors the lookup: a symlink is followed through its full client
// chain (relative targets against the client directory, absolute targets
// against the client root) and the target path is not re-adjudicated by the
// mount's ownership rules. The result is presented as a read-only regular
// file, so lstat reports the target rather than the link.
func resolverStat(filename string) (proto.Attr, syscall.Errno) {
	fi, err := os.Stat(filename)
	if err != nil {
		return proto.Attr{}, errnoFromErr(err)
	}
	attr := hostAttr(fi)
	attr.Mode = proto.SIFREG | attr.Mode&0o7777
	attr.Nlink = 1
	return attr, 0
}

// freshness is the generation a daemon request was sent in. A result may be
// retained only when no invalidation happened in between: the reply may have
// been produced before that invalidation and delivered after it.
type freshness struct {
	epoch uint64
	// seq orders requests, so a reply to an earlier one cannot replace a fact
	// that a later one already established.
	seq uint64
}

// beginRequest records the generation the caller's request is about to be sent
// in. Pass the value to the corresponding retain call.
func (s *mountState) beginRequest() freshness {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	s.seq++
	return freshness{epoch: s.epoch, seq: s.seq}
}

// retainedResolve answers a path from a result the view already holds. Only a
// result obtained from the daemon is ever stored here; the window starts when
// that result arrived and a hit never extends it.
func (s *mountState) retainedResolve(p string) (backing, bool) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	held, ok := s.resolved[p]
	if !ok {
		return backing{}, false
	}
	now := time.Now()
	if held.meta {
		now = s.content.clockNow()
	}
	if !now.Before(held.until) {
		s.dropResolvedLocked(p)
		return backing{}, false
	}
	// Metadata kept beyond the default window must still hold budget and have
	// been admitted by the current session state; eviction or watcher failure
	// sends the next query back to the remote.
	if held.meta && !s.content.touchMeta(metaPathKey(p), now) {
		s.dropResolvedLocked(p)
		return backing{}, false
	}
	if held.prefilled {
		if cur, known := s.dirIDs[path.Dir(p)]; !known || cur.id != held.parent {
			s.dropResolvedLocked(p)
			return backing{}, false
		}
	}
	return held.src, true
}

// retainResolve stores a resolution result. Two replies are never stored: one
// that says this session established the name, and one produced while a command
// of this session was running. In both cases the session may delete or rename
// the name next, so the next query has to reach the daemon.
//
// A reply sent before a disconnect belongs to a connection that is gone: it is
// neither stored nor allowed to change what the current connection has since
// obtained. Below the lock, a stale generation returns before any write or
// deletion, so a late reply cannot evict a result that arrived after it.
func (s *mountState) retainResolve(p string, src backing, created, volatile bool, sent freshness) {
	if src.kind != sourceRemote && src.kind != sourceUnion {
		return
	}
	// A fresh remote attribute that differs from the content cache snapshot
	// means the cached bytes describe an older version. Drop the content entry
	// before publishing the new attributes, so the following named read cannot
	// pair new attributes with old bytes.
	s.content.reconcile(p, src.attr)
	meta := s.metaTarget(p)
	now := time.Now()
	if meta {
		now = s.content.clockNow()
	}
	s.cacheMu.Lock()
	if sent.epoch != s.epoch {
		s.cacheMu.Unlock()
		return
	}
	if sent.seq <= s.staleAfter {
		s.cacheMu.Unlock()
		return
	}
	if cur, ok := s.resolved[p]; ok && cur.seq > sent.seq {
		// A reply to an earlier request must not replace what a later one has
		// already established.
		s.cacheMu.Unlock()
		return
	}
	if created || volatile {
		s.dropResolvedLocked(p)
		s.cacheMu.Unlock()
		return
	}
	if meta {
		until := now.Add(s.content.metaMaxAgeDur())
		if !s.content.admitMeta(metaPathKey(p), metaResolveSize(p), until) {
			s.dropResolvedLocked(p)
			s.cacheMu.Unlock()
			return
		}
		s.resolved[p] = retainedResult{src: src, until: until, seq: sent.seq, meta: true}
	} else {
		if cur, ok := s.resolved[p]; ok && cur.meta {
			s.content.releaseMeta(metaPathKey(p))
		}
		s.resolved[p] = retainedResult{src: src, until: now.Add(EntryRetention), seq: sent.seq}
	}
	if kind(src.attr.Mode) == proto.SIFDIR && src.attr.Ino != 0 {
		s.confirmDirLocked(p, dirID{dev: src.attr.Dev, ino: src.attr.Ino}, sent.seq)
	}
	s.pruneLocked(time.Now())
	s.cacheMu.Unlock()
}

func (s *mountState) statfsNow() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// syncOpenMeta republishes the attributes a named open just observed so a
// later stat cannot pair the newly read content with the older snapshot. A
// created or volatile reply is never retained, and an open that observed the
// retained snapshot itself leaves the window alone, so ordinary opens never
// extend metadata_max_age.
func (s *mountState) syncOpenMeta(p string, src backing, created, volatile bool, sent freshness) {
	if !s.metaTarget(p) {
		return
	}
	if !created && !volatile {
		s.cacheMu.Lock()
		held, ok := s.resolved[p]
		keep := ok && held.meta && sameMetaSnapshot(held.src.attr, src.attr)
		s.cacheMu.Unlock()
		if keep {
			return
		}
	}
	s.retainResolve(p, src, created, volatile, sent)
}

// retainedStatfs answers a remote capacity query from a result that arrived
// within the C-29 window. The window starts at arrival and a hit never extends
// it; the exact expiry instant is a miss.
func (s *mountState) retainedStatfs(p string) (proto.Statfs, bool) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	held, ok := s.statfs[p]
	if !ok {
		return proto.Statfs{}, false
	}
	if !s.statfsNow().Before(held.until) {
		delete(s.statfs, p)
		return proto.Statfs{}, false
	}
	return held.value, true
}

// retainStatfs stores one successful remote capacity result. A reply from a
// connection that is already gone is dropped so a late answer cannot refill
// what the disconnect cleared.
func (s *mountState) retainStatfs(p string, st proto.Statfs, sent freshness) {
	now := s.statfsNow()
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if sent.epoch != s.epoch {
		return
	}
	if cur, ok := s.statfs[p]; ok && cur.seq > sent.seq {
		return
	}
	s.statfs[p] = statfsRetention{value: st, until: now.Add(StatfsRetention), seq: sent.seq}
	if len(s.statfs) > 4096 {
		for name, held := range s.statfs {
			if !now.Before(held.until) {
				delete(s.statfs, name)
			}
		}
	}
}

// forgetStatfs drops the old capacity result when a source query fails, so an
// error is never answered from the previous value and is never retained.
func (s *mountState) forgetStatfs(p string, sent freshness) {
	s.cacheMu.Lock()
	if cur, ok := s.statfs[p]; !ok || cur.seq <= sent.seq {
		delete(s.statfs, p)
	}
	s.cacheMu.Unlock()
}

func (s *mountState) forgetResolve(p string) {
	s.cacheMu.Lock()
	s.dropResolvedLocked(p)
	s.cacheMu.Unlock()
}

// forgetPath drops the retained result for one name and the retained listing of
// its parent: the session just changed that entry through the view, so the next
// query must show the change rather than a result obtained before it.
func (s *mountState) forgetPath(p string) {
	s.cacheMu.Lock()
	s.dropResolvedLocked(p)
	s.forgetListingLocked(path.Dir(p))
	s.markStaleLocked()
	s.cacheMu.Unlock()
	s.content.invalidate(p)
}

// forgetMetaPath invalidates a metadata-cache entry after a remote open or read
// observed an identity that disagrees with it (C-19). A default one-second
// retained answer keeps its own window, as the default C-19 rule prescribes.
func (s *mountState) forgetMetaPath(p string) {
	s.cacheMu.Lock()
	if held, ok := s.resolved[p]; ok && held.meta {
		s.dropResolvedLocked(p)
		s.forgetListingLocked(path.Dir(p))
		s.markStaleLocked()
	}
	s.cacheMu.Unlock()
}

// forgetIdentity drops every retained name and listing that belongs to the
// file inode a write changed, across hardlink aliases. The caller also passes
// the opened path so an identity-less entry is still handled conservatively.
func (s *mountState) forgetIdentity(dev, ino uint64, knownPath string) {
	if dev == 0 && ino == 0 {
		if knownPath != "" {
			s.forgetPath(knownPath)
		}
		return
	}
	s.content.invalidateIdentity(dev, ino)
	s.cacheMu.Lock()
	names := map[string]bool{}
	for name, held := range s.resolved {
		if held.src.attr.Dev == dev && held.src.attr.Ino == ino {
			names[name] = true
		}
	}
	if knownPath != "" {
		names[knownPath] = true
	}
	for name := range names {
		s.dropResolvedLocked(name)
		s.forgetListingLocked(path.Dir(name))
	}
	for id, held := range s.listings {
		for _, entry := range held.ents {
			if entry.Attr.Dev == dev && entry.Attr.Ino == ino {
				s.dropListingLocked(id)
				s.forgetListingLocked(held.at)
				break
			}
		}
	}
	s.markStaleLocked()
	s.cacheMu.Unlock()
}

// forgetWriteIdentity applies C-30 to a write while preserving C-19 for paths
// outside the read-cache targets. When the opened name is not a cache target,
// only an existing cached alias of the same inode makes the broader identity
// invalidation necessary; otherwise the original path rule stands alone.
func (s *mountState) forgetWriteIdentity(dev, ino uint64, knownPath string) {
	if knownPath != "" && s.retainedTarget(knownPath) {
		s.forgetIdentity(dev, ino, knownPath)
		return
	}
	if dev == 0 && ino == 0 {
		return
	}
	affected := map[string]bool{}
	if s.content != nil {
		for _, name := range s.content.namesByIdentity(dev, ino) {
			if s.retainedTarget(name) {
				affected[name] = true
			}
		}
	}
	s.cacheMu.Lock()
	var resolvedNames []string
	for name, held := range s.resolved {
		if held.src.attr.Dev == dev && held.src.attr.Ino == ino {
			resolvedNames = append(resolvedNames, name)
		}
	}
	s.cacheMu.Unlock()
	for _, name := range resolvedNames {
		if s.retainedTarget(name) {
			affected[name] = true
		}
	}
	if len(affected) == 0 {
		return
	}
	s.content.invalidateIdentity(dev, ino)
	s.cacheMu.Lock()
	for name := range affected {
		s.dropResolvedLocked(name)
		s.forgetListingLocked(path.Dir(name))
	}
	for id, held := range s.listings {
		if !s.retainedTarget(held.at) {
			continue
		}
		for _, entry := range held.ents {
			if entry.Attr.Dev == dev && entry.Attr.Ino == ino {
				s.dropListingLocked(id)
				break
			}
		}
	}
	s.markStaleLocked()
	s.cacheMu.Unlock()
}

// forgetTree drops retained results at or below p, for a renamed or removed
// directory whose children are addressed through the old prefix.
func (s *mountState) forgetTree(p string) {
	s.cacheMu.Lock()
	for name := range s.resolved {
		if name == p || strings.HasPrefix(name, p+"/") {
			s.dropResolvedLocked(name)
		}
	}
	for id, held := range s.listings {
		if held.at == p || strings.HasPrefix(held.at, p+"/") {
			s.dropListingLocked(id)
		}
	}
	s.markStaleLocked()
	s.cacheMu.Unlock()
	s.content.invalidateTree(p)
}

// markStaleLocked advances the invalidation watermark under cacheMu. Requests
// begun before it carry a sequence at or below the watermark and are dropped
// when they try to retain their reply or listing.
func (s *mountState) markStaleLocked() {
	s.seq++
	if s.seq > s.staleAfter {
		s.staleAfter = s.seq
	}
}

// retainedListing answers a directory enumeration for the inode the handle
// opened. A listing is a single result: reusing it does not restart its window.
// The returned entries are the stored slice, shared with every reader of this
// listing; callers must not write to them.
func (s *mountState) retainedListing(id dirID) ([]proto.DirEntry, bool) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	held, ok := s.listings[id]
	if !ok {
		return nil, false
	}
	now := time.Now()
	if held.meta {
		now = s.content.clockNow()
	}
	if !now.Before(held.until) {
		s.dropListingLocked(id)
		return nil, false
	}
	if held.meta && !s.content.touchMeta(metaListingKey(id), now) {
		s.dropListingLocked(id)
		return nil, false
	}
	return held.ents, true
}

// retainListing stores one enumeration for the inode it was read from, together
// with the child attributes that travelled with it. Every stored child shares
// the listing's expiry, so a later lookup of a listed child neither asks the
// daemon nor starts a new window.
//
// Path-keyed child results are stored only when the daemon confirmed that the
// path the caller named still holds the listed inode: a listing taken through a
// handle describes the inode that handle opened, which another directory may
// have replaced at that path. Names whose creation the daemon attributed to
// this session are skipped, as is any name the local overlay covers: only a
// positive answer that still belongs to the daemon may be reused. A listing
// produced while a session command ran is not stored at all: that command may
// change any of the children next.
func (s *mountState) retainListing(id dirID, at string, ents []proto.DirEntry, volatile bool, sent freshness) {
	listingMeta := at != "" && s.metaTarget(at)
	now := time.Now()
	if listingMeta {
		now = s.content.clockNow()
	}
	until := now.Add(EntryRetention)
	if listingMeta {
		until = now.Add(s.content.metaMaxAgeDur())
	}
	// The caller hands over the slice it decoded, and the view stores that
	// slice rather than a second copy: nothing writes to a listing after it is
	// received, and an overlay merge builds its own slice instead.
	kept := ents
	type candidate struct {
		name  string
		src   backing
		meta  bool
		until time.Time
	}
	var candidates []candidate
	if at != "" {
		view := s.overlayView(at, kept)
		covered := make(map[string]bool, len(view.entries)+len(view.shadow))
		for _, entry := range view.entries {
			covered[entry.Name] = true
		}
		for name := range view.shadow {
			covered[name] = true
		}
		for _, entry := range kept {
			if entry.Created || covered[entry.Name] || entry.Attr.Ino == 0 {
				continue
			}
			child := path.Join(at, entry.Name)
			// The listing describes the daemon's tree, but not every name below
			// that path belongs to it in this view: a declared local tree, an
			// asset or a mount point keeps its own source. Filing the daemon's
			// answer for such a name would answer the next lookup with remote
			// attributes before the route is consulted.
			r := s.route(child)
			switch r.kind {
			case sourceRemote, sourceUnion:
			default:
				continue
			}
			attr := entry.Attr
			if r.kind == sourceUnion && kind(attr.Mode) != proto.SIFDIR {
				// A structural ancestor need not be a directory on the daemon
				// side. A fresh lookup keeps the view's placeholder for it, so a
				// prefilled answer carrying the daemon's type would give the same
				// path a second identity. The kernel then drops the cached inode,
				// which also detaches any mount the launcher placed below it.
				attr = r.attr
			}
			childMeta := listingMeta || s.metaTarget(child)
			childUntil := until
			if childMeta && !listingMeta {
				childUntil = s.content.clockNow().Add(s.content.metaMaxAgeDur())
			}
			candidates = append(candidates, candidate{
				name: child, src: backing{kind: r.kind, attr: attr, readOnly: r.readOnly},
				meta: childMeta, until: childUntil,
			})
		}
	}
	s.cacheMu.Lock()
	if sent.epoch != s.epoch {
		// A reply from a connection that is gone neither stores its listing nor
		// removes what the current connection has already obtained.
		s.cacheMu.Unlock()
		return
	}
	if sent.seq <= s.staleAfter {
		s.cacheMu.Unlock()
		return
	}
	if volatile {
		s.dropListingLocked(id)
		if at != "" {
			s.forgetListingLocked(at)
		}
		s.cacheMu.Unlock()
		return
	}
	for _, entry := range candidates {
		if cur, exists := s.resolved[entry.name]; exists && cur.seq > sent.seq {
			continue
		}
		// A listing is a fresh remote attribute set too: if it disagrees with a
		// cached content snapshot, the cached bytes are from another version.
		s.content.reconcile(entry.name, entry.src.attr)
		if entry.meta {
			if !s.content.admitMeta(metaPathKey(entry.name), metaResolveSize(entry.name), entry.until) {
				continue
			}
		} else if cur, exists := s.resolved[entry.name]; exists && cur.meta {
			s.content.releaseMeta(metaPathKey(entry.name))
		}
		s.resolved[entry.name] = retainedResult{
			src:       entry.src,
			until:     entry.until,
			seq:       sent.seq,
			parent:    id,
			prefilled: true,
			meta:      entry.meta,
		}
	}
	if cur, ok := s.listings[id]; !ok || cur.seq <= sent.seq {
		if listingMeta {
			if s.content.admitMeta(metaListingKey(id), metaListingSize(at, kept), until) {
				s.listings[id] = retainedListing{ents: kept, until: until, seq: sent.seq, at: at, meta: true}
			} else {
				s.dropListingLocked(id)
			}
		} else {
			if ok && cur.meta {
				s.dropListingLocked(id)
			}
			s.listings[id] = retainedListing{ents: kept, until: until, seq: sent.seq, at: at}
		}
	}
	if at != "" {
		s.confirmDirLocked(at, id, sent.seq)
	}
	s.pruneLocked(time.Now())
	s.cacheMu.Unlock()
}

// pruneLocked drops expired entries once a session has touched enough paths
// that the maps would otherwise keep growing with results nobody reads again.
func (s *mountState) pruneLocked(now time.Time) {
	if len(s.resolved) > 4096 {
		for p, held := range s.resolved {
			if !now.Before(held.until) {
				s.dropResolvedLocked(p)
			}
		}
	}
	if len(s.listings) > 512 {
		for p, held := range s.listings {
			if !now.Before(held.until) {
				s.dropListingLocked(p)
			}
		}
	}
}

// forgetListing drops every enumeration taken at dir, for a change the view
// made to its children. Listings are keyed by inode, so the name is matched
// against the name each listing was taken under.
func (s *mountState) forgetListing(dir string) {
	s.cacheMu.Lock()
	s.forgetListingLocked(dir)
	s.cacheMu.Unlock()
}

func (s *mountState) forgetListingLocked(dir string) {
	// A listing read from a handle whose name the daemon could not confirm has
	// no path, so no path change can make it stale.
	if dir == "" {
		return
	}
	for id, held := range s.listings {
		if held.at == dir {
			s.dropListingLocked(id)
		}
	}
}

// invalidate drops every retained C-19 result and moves the generation forward.
// Moving the generation under the same lock keeps a reply delivered just before
// the loss from being stored after it.
func (s *mountState) invalidate() {
	s.invalidateRetained(false)
}

// connectionLost drops all retained results, including remote capacity results
// that C-29 says a lost connection must win over. A new session starts from an
// empty generation, so its first capacity query goes back to the source.
func (s *mountState) connectionLost() {
	s.invalidateRetained(true)
}

func (s *mountState) invalidateRetained(clearStatfs bool) {
	s.cacheMu.Lock()
	s.epoch++
	s.markStaleLocked()
	s.resolved = map[string]retainedResult{}
	s.listings = map[dirID]retainedListing{}
	s.dirIDs = map[string]dirFact{}
	if clearStatfs {
		s.statfs = map[string]statfsRetention{}
	}
	s.cacheMu.Unlock()
	s.content.disable()
}

// watchInvalidated applies a watcher notification for the named paths: their
// content cache entries and C-19 retained metadata are dropped together, so
// the next stat and named read both reach the remote and agree on one version.
func (s *mountState) watchInvalidated(names []string) {
	if s.content != nil {
		for _, name := range names {
			s.content.invalidateTree(name)
		}
	}
	s.cacheMu.Lock()
	for _, p := range names {
		p = path.Clean(p)
		s.dropResolvedLocked(p)
		delete(s.dirIDs, p)
		s.forgetListingLocked(p)
		s.forgetListingLocked(path.Dir(p))
		for held := range s.resolved {
			if strings.HasPrefix(held, p+"/") {
				s.dropResolvedLocked(held)
			}
		}
		for id, held := range s.listings {
			if strings.HasPrefix(held.at, p+"/") {
				s.dropListingLocked(id)
			}
		}
	}
	s.markStaleLocked()
	s.cacheMu.Unlock()
}

// watchBroken is the watcher failure fallback: stop serving cached content and
// drop every retained metadata answer, leaving direct remote reads (C-19).
func (s *mountState) watchBroken() {
	if s.content != nil {
		s.content.disable()
	}
	s.invalidate()
}

// confirmDirLocked records that this path names id, unless a later request has
// already established a newer fact. A listing delivered late must not put the
// directory it was read from back over a replacement the view has since
// resolved.
func (s *mountState) confirmDirLocked(p string, id dirID, seq uint64) {
	if cur, ok := s.dirIDs[p]; ok && cur.seq > seq {
		return
	}
	s.dirIDs[p] = dirFact{id: id, seq: seq}
}

// forgetNames drops the answers for the names a command of this session
// changed. Only those names leave the cache: the command reported them, so no
// other name is affected.
func (s *mountState) forgetNames(names []string) {
	if s.content != nil {
		for _, p := range names {
			s.content.invalidateTree(p)
		}
	}
	s.cacheMu.Lock()
	for _, p := range names {
		s.dropResolvedLocked(p)
		delete(s.dirIDs, p)
		s.forgetListingLocked(p)
		s.forgetListingLocked(path.Dir(p))
		for held := range s.resolved {
			if strings.HasPrefix(held, p+"/") {
				s.dropResolvedLocked(held)
			}
		}
	}
	s.markStaleLocked()
	s.cacheMu.Unlock()
}

func (s *mountState) resolveHost(filename string, r route) (*hostObject, bool, error) {
	if r.asset != nil {
		return r.asset.host, false, r.asset.err
	}
	if r.tree.err != nil {
		return nil, false, r.tree.err
	}
	if r.tree.dynamic {
		if err := r.tree.requireDirectoryRoot(); err != nil {
			return nil, false, err
		}
	}
	parent, name, err := r.tree.parent(r.relative)
	if err != nil {
		if r.tree.dynamic && (errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP)) {
			if rootErr := r.tree.requireDirectoryRoot(); rootErr != nil {
				return nil, false, rootErr
			}
		}
		return nil, false, err
	}
	defer parent.Close()
	host, err := pinHostAt(parent, name)
	if err == nil && r.tree.dynamic && r.relative == r.tree.relative && kind(host.attr.Mode) != proto.SIFDIR {
		host.close()
		return nil, false, syscall.ENOENT
	}
	return host, true, err
}

func (s *mountState) track(host *hostObject) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		host.close()
		return false
	}
	s.objects[host] = struct{}{}
	return true
}

func (s *mountState) close() error {
	if s.observe != nil {
		s.observe.write()
	}
	s.content.clear()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	objects := s.objects
	s.objects = nil
	trees := append([]*localTree(nil), s.trees...)
	retired := append([]*os.File(nil), s.retired...)
	s.retired = nil
	s.mu.Unlock()
	var result error
	for host := range objects {
		result = errors.Join(result, host.close())
	}
	for _, tree := range trees {
		if tree.fd != nil {
			result = errors.Join(result, tree.fd.Close())
		}
	}
	for _, fd := range retired {
		result = errors.Join(result, fd.Close())
	}
	return result
}

// openLocalTree resolves only the explicitly configured root at construction.
// Every later component is resolved relative to the pinned descriptor with
// O_NOFOLLOW. The root itself stays pinned: an exact entry names one directory,
// and a path replaced after the mount must not redirect reads or writes into a
// different inode. This surviving descriptor is what lets a configuration tree
// keep its contents when its host path is renamed away or replaced by a
// symlink; the root's name is not re-consulted on every operation.
//
// A missing root keeps a pinned nearest-existing parent so it can be created,
// without falling back to the daemon or following a later symlink.
func openLocalTree(prefix string, readOnly bool) *localTree {
	tree := &localTree{prefix: prefix, readOnly: readOnly}
	if !path.IsAbs(prefix) {
		tree.err = fmt.Errorf("local tree %q is not absolute", prefix)
		return tree
	}
	cleaned := path.Clean(prefix)
	candidate := cleaned
	for {
		dir, err := pinHostDirectoryPath(candidate)
		if err == nil {
			tree.fd = dir
			if candidate != cleaned {
				tree.relative = strings.TrimPrefix(strings.TrimPrefix(cleaned, candidate), "/")
			}
			return tree
		}
		if errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
			// C-6: an existing literal entry that is not a real directory is a
			// type conflict. It fails allocation instead of following the link,
			// ignoring the entry, or serving the daemon's same-named tree.
			tree.err = fmt.Errorf("local tree %q is not a directory", prefix)
			return tree
		}
		if !errors.Is(err, syscall.ENOENT) && !errors.Is(err, os.ErrNotExist) {
			tree.err = err
			return tree
		}
		if candidate == "/" {
			tree.err = err
			return tree
		}
		candidate = path.Dir(candidate)
	}
}

// openLocalTreeRelative pins pinRoot and walks relative one component at a time
// with O_NOFOLLOW. It stops at the parent of the tree root, keeping the root
// itself in relative: a tree must never answer for an inode whose name is gone.
// Pinning the root would keep a removed directory looking present with nlink
// zero, make rmdir(".") fail EINVAL, and leave its stale name in a listing; the
// parent pin instead makes the next lookup ENOENT and lets an explicit mkdir
// recreate the root with the caller's mode.
//
// The first missing or non-directory ancestor is where the walk stops: the last
// directory opened stays pinned and the rest is kept in relative, so a later
// mkdir creates exactly those components inside the authorized tree. A symlink
// is never resolved into extra local authorization; operations through it fail
// instead.
func openLocalTreeRelative(pinRoot, relative, prefix string, readOnly bool) *localTree {
	tree := &localTree{prefix: prefix, readOnly: readOnly, dynamic: true}
	dir, err := pinHostDirectoryPath(pinRoot)
	if err != nil {
		tree.err = err
		return tree
	}
	if relative == "" || relative == "." {
		// A configured prefix equal to its anchor leaves no component below the
		// pin. Dynamic patterns always match at least one name below the
		// anchor, so production reaches this only for a root that is the
		// anchor itself; there is nothing to unpin in that case.
		tree.fd = dir
		return tree
	}
	if path.IsAbs(relative) || relative == ".." || strings.HasPrefix(relative, "../") {
		dir.Close()
		tree.err = syscall.EPERM
		return tree
	}
	parts := strings.Split(relative, "/")
	// Only ancestors are opened. The final component is the tree root and is
	// validated below without being pinned.
	for i := 0; i < len(parts)-1; i++ {
		if parts[i] == "" || parts[i] == "." {
			continue
		}
		next, err := openHostDirectoryAt(dir, parts[i])
		if err == nil {
			dir.Close()
			dir = next
			continue
		}
		if errors.Is(err, syscall.ENOENT) {
			tree.fd = dir
			tree.relative = strings.Join(parts[i:], "/")
			tree.state = treeReserved
			return tree
		}
		dir.Close()
		if errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
			tree.ignored = true
			return tree
		}
		tree.err = err
		return tree
	}
	// Only a real directory is a local tree root. A file or symlink match is
	// ignored and diagnosed by the caller; it never resolves the link target or
	// fails the session. A missing root is installable: the first mkdir is what
	// creates it, with the requested mode.
	if host, err := pinHostAt(dir, parts[len(parts)-1]); err == nil {
		mode := kind(host.attr.Mode)
		host.close()
		if mode != proto.SIFDIR {
			dir.Close()
			tree.ignored = true
			return tree
		}
	} else if errors.Is(err, syscall.ENOENT) {
		tree.fd = dir
		tree.relative = parts[len(parts)-1]
		tree.state = treeReserved
		return tree
	} else {
		dir.Close()
		if errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
			tree.ignored = true
			return tree
		}
		tree.err = err
		return tree
	}
	tree.fd = dir
	tree.relative = parts[len(parts)-1]
	return tree
}

// pinHostDirectoryPath opens an absolute directory by walking each component
// from / with O_NOFOLLOW. It never resolves a symlink into authorization: a
// symlink, file, or missing component is an error, and the caller gets no
// descriptor it could use outside the path it named.
func pinHostDirectoryPath(filename string) (*os.File, error) {
	if !path.IsAbs(filename) {
		return nil, syscall.EPERM
	}
	dir, err := openHostDirectory("/")
	if err != nil {
		return nil, err
	}
	if filename == "/" {
		return dir, nil
	}
	for _, part := range strings.Split(strings.TrimPrefix(filepath.Clean(filename), "/"), "/") {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			dir.Close()
			return nil, syscall.EPERM
		}
		next, err := openHostDirectoryAt(dir, part)
		dir.Close()
		if err != nil {
			return nil, err
		}
		dir = next
	}
	return dir, nil
}

// isLiteralRoot reports whether p is the root of a literal local declaration.
// Only literal roots follow C-6 root semantics; a glob-selected root keeps its
// dynamic rule.
func (s *mountState) isLiteralRoot(p string, r route) bool {
	return r.kind == sourceHost && r.tree != nil && s.exactRoots[p] && r.relative == r.tree.relative
}

// openRootParent opens the host directory holding the name of a root
// declaration, walking from / without following symlinks.
func openRootParent(p string) (*os.File, string, error) {
	parent, err := pinHostDirectoryPath(path.Dir(p))
	if err != nil {
		return nil, "", err
	}
	return parent, path.Base(p), nil
}

// convertRootToName replaces a pinned literal root tree whose name was removed
// or moved with a name-based tree rooted at its parent. The declaration still
// owns the path: lookups see ENOENT while the name is missing, and an explicit
// mkdir recreates the root on this machine.
func (s *mountState) convertRootToName(p string, old *localTree, parent *os.File) {
	replacement := &localTree{prefix: p, fd: parent, relative: path.Base(p), readOnly: old.readOnly}
	s.mu.Lock()
	for i, tree := range s.trees {
		if tree == old {
			s.trees[i] = replacement
			break
		}
	}
	s.indexTreeLocked(replacement)
	if old.fd != nil {
		s.retired = append(s.retired, old.fd)
	}
	s.compileChildren()
	s.mu.Unlock()
}

func (t *localTree) parent(relative string) (*os.File, string, error) {
	if t.err != nil {
		return nil, "", t.err
	}
	if relative == "" || relative == "." {
		fd, err := unix.FcntlInt(t.fd.Fd(), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return nil, "", err
		}
		return os.NewFile(uintptr(fd), t.prefix), ".", nil
	}
	if path.IsAbs(relative) || relative == ".." || strings.HasPrefix(relative, "../") {
		return nil, "", syscall.EPERM
	}
	fd, err := unix.FcntlInt(t.fd.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, "", err
	}
	parent := os.NewFile(uintptr(fd), t.prefix)
	parts := strings.Split(relative, "/")
	for _, component := range parts[:len(parts)-1] {
		if component == "" || component == "." {
			continue
		}
		if component == ".." {
			parent.Close()
			return nil, "", syscall.EPERM
		}
		next, err := openHostDirectoryAt(parent, component)
		parent.Close()
		if err != nil {
			return nil, "", err
		}
		parent = next
	}
	return parent, parts[len(parts)-1], nil
}

// ensureParent creates missing directory components along relative, except the
// final component. It is used only by mutations: a lookup must not materialize
// a declared local path, while an explicit mkdir/create must be able to reach a
// dynamic root whose wildcard ancestors do not exist on this machine yet. Every
// component is created or opened through a pinned directory descriptor with
// O_NOFOLLOW, so a symlink never becomes local authorization.
func (t *localTree) ensureParent(relative string) error {
	if t.err != nil {
		return t.err
	}
	if relative == "" || relative == "." {
		return nil
	}
	if path.IsAbs(relative) || relative == ".." || strings.HasPrefix(relative, "../") {
		return syscall.EPERM
	}
	fd, err := unix.FcntlInt(t.fd.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	parent := os.NewFile(uintptr(fd), t.prefix)
	// parent is rebound as the walk descends, so the closure reads the field at
	// return time. `defer parent.Close()` would have evaluated the receiver now
	// and closed the first descriptor twice, leaking the last one until GC.
	defer func() { _ = parent.Close() }()
	parts := strings.Split(relative, "/")
	for _, component := range parts[:len(parts)-1] {
		if component == "" || component == "." {
			continue
		}
		if component == ".." {
			return syscall.EPERM
		}
		next, err := openHostDirectoryAt(parent, component)
		if err == nil {
			parent.Close()
			parent = next
			continue
		}
		if !errors.Is(err, syscall.ENOENT) {
			return err
		}
		if err := unix.Mkdirat(int(parent.Fd()), component, 0o755); err != nil && !errors.Is(err, syscall.EEXIST) {
			return err
		}
		next, err = openHostDirectoryAt(parent, component)
		if err != nil {
			return err
		}
		parent.Close()
		parent = next
	}
	return nil
}

func (t *localTree) lookup(filename string) (*hostObject, error) {
	if t.dynamic {
		if err := t.requireDirectoryRoot(); err != nil {
			return nil, err
		}
	}
	relative := strings.TrimPrefix(strings.TrimPrefix(filename, t.prefix), "/")
	relative = path.Join(t.relative, relative)
	parent, name, err := t.parent(relative)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	return pinHostAt(parent, name)
}

// requireDirectoryRoot verifies that the dynamic root still names a real
// directory. A root removed or replaced by a non-directory is missing for this
// local rule, so the caller answers ENOENT instead of exposing the replacement
// or falling back to a same-named remote entry.
func (t *localTree) requireDirectoryRoot() error {
	if t.err != nil {
		return t.err
	}
	if t.fd == nil {
		return syscall.ENOENT
	}
	if t.relative == "" || t.relative == "." {
		t.markIncluded()
		return nil
	}
	fd, err := unix.FcntlInt(t.fd.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	dir := os.NewFile(uintptr(fd), t.prefix)
	for _, component := range strings.Split(t.relative, "/") {
		if component == "" || component == "." {
			continue
		}
		if component == ".." {
			dir.Close()
			return syscall.EPERM
		}
		next, err := openHostDirectoryAt(dir, component)
		dir.Close()
		if err != nil {
			if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
				return syscall.ENOENT
			}
			return err
		}
		dir = next
	}
	dir.Close()
	t.markIncluded()
	return nil
}

// includeIfDirectory records that a mutation materialized the root as a real
// directory, so a later replacement keeps the included-root ENOENT behavior.
func (t *localTree) includeIfDirectory() {
	if t.isReserved() {
		_ = t.requireDirectoryRoot()
	}
}

func (t *localTree) isReserved() bool {
	return t.reservation() == treeReserved
}

func (t *localTree) reservation() treeLifecycle {
	t.stateMu.Lock()
	defer t.stateMu.Unlock()
	return t.state
}

func (t *localTree) markIncluded() bool {
	t.stateMu.Lock()
	defer t.stateMu.Unlock()
	if t.state == treeReserved {
		t.state = treeIncluded
	}
	return t.state == treeIncluded
}

func (t *localTree) discardReserved() treeDiscardOutcome {
	t.stateMu.Lock()
	defer t.stateMu.Unlock()
	switch t.state {
	case treeReserved:
		t.state = treeDiscarded
		return discardNow
	case treeIncluded:
		return discardIncluded
	default:
		return discardAlready
	}
}

// classifyReserved checks what a root reserved while missing names now. Only
// a real directory clears the reservation; a non-directory is ignored like
// any other non-directory glob match instead of staying an included root.
func (t *localTree) classifyReserved() (reservedRootState, error) {
	if t.err != nil {
		return reservedRootMissing, t.err
	}
	if t.fd == nil {
		return reservedRootMissing, nil
	}
	if t.relative == "" || t.relative == "." {
		return reservedRootDirectory, nil
	}
	fd, err := unix.FcntlInt(t.fd.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return reservedRootMissing, err
	}
	dir := os.NewFile(uintptr(fd), t.prefix)
	for _, component := range strings.Split(t.relative, "/") {
		if component == "" || component == "." {
			continue
		}
		if component == ".." {
			dir.Close()
			return reservedRootMissing, syscall.EPERM
		}
		next, err := openHostDirectoryAt(dir, component)
		dir.Close()
		if err == nil {
			dir = next
			continue
		}
		switch {
		case errors.Is(err, syscall.ENOENT):
			return reservedRootMissing, nil
		case errors.Is(err, syscall.ENOTDIR), errors.Is(err, syscall.ELOOP):
			return reservedRootIgnored, nil
		default:
			return reservedRootMissing, err
		}
	}
	dir.Close()
	return reservedRootDirectory, nil
}

func openHostAsset(filename string) (*hostObject, error) {
	parentPath, err := filepath.EvalSymlinks(filepath.Dir(filename))
	if err != nil {
		return nil, err
	}
	parent, err := openHostDirectory(parentPath)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	host, err := pinHostAt(parent, filepath.Base(filename))
	if err != nil {
		return nil, err
	}
	if kind(host.attr.Mode) == proto.SIFLNK {
		// Exact asset aliases point at another compiled exact asset, not at an
		// ungranted host directory symlink or a daemon-specific alias target.
		host.link, err = filepath.EvalSymlinks(filename)
		if err != nil {
			host.close()
			return nil, err
		}
		host.attr.Size = uint64(len(host.link))
	} else if kind(host.attr.Mode) != proto.SIFREG {
		host.close()
		return nil, fmt.Errorf("host runtime/executable asset %q is not a regular file", filename)
	}
	return host, nil
}

func identityIno(domain string, a proto.Attr, filename string) uint64 {
	h := uint64(1469598103934665603)
	for i := range domain {
		h = (h ^ uint64(domain[i])) * 1099511628211
	}
	if a.Ino == 0 {
		for i := range filename {
			h = (h ^ uint64(filename[i])) * 1099511628211
		}
	} else {
		for _, value := range [2]uint64{a.Dev, a.Ino} {
			for range 8 {
				h = (h ^ (value & 0xff)) * 1099511628211
				value >>= 8
			}
		}
	}
	if h == 0 || h == ^uint64(0) {
		return 1
	}
	return h
}

func sameIdentity(a, b proto.Attr) bool {
	return a.Ino == 0 || b.Ino == 0 || a.Ino == b.Ino && a.Dev == b.Dev && kind(a.Mode) == kind(b.Mode)
}

// create pins the parent before opening the leaf and delays truncation until
// the opened inode is known not to be an immutable executable/runtime alias.
func (t *localTree) create(relative string, flags, mode uint32, protected map[[2]uint64]bool) (*os.File, proto.Attr, error) {
	if t.readOnly {
		return nil, proto.Attr{}, syscall.EROFS
	}
	if err := t.ensureParent(relative); err != nil {
		return nil, proto.Attr{}, err
	}
	parent, name, err := t.parent(relative)
	if err != nil {
		return nil, proto.Attr{}, err
	}
	defer parent.Close()
	openFlags := int(flags)&^syscall.O_TRUNC | unix.O_CREAT | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Openat(int(parent.Fd()), name, openFlags, mode&0o7777)
	if err != nil {
		return nil, proto.Attr{}, err
	}
	f := os.NewFile(uintptr(fd), name)
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, proto.Attr{}, err
	}
	attr := hostAttr(fi)
	if flags&uint32(os.O_WRONLY|os.O_RDWR|os.O_APPEND|os.O_TRUNC) != 0 && protected[[2]uint64{attr.Dev, attr.Ino}] {
		f.Close()
		return nil, proto.Attr{}, syscall.EROFS
	}
	if flags&uint32(os.O_TRUNC) != 0 {
		if err := f.Truncate(0); err != nil {
			f.Close()
			return nil, proto.Attr{}, err
		}
		fi, err = f.Stat()
		if err != nil {
			f.Close()
			return nil, proto.Attr{}, err
		}
		attr = hostAttr(fi)
	}
	return f, attr, nil
}
