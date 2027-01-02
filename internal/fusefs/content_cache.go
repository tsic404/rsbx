package fusefs

import (
	"fmt"
	"path"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hanwen/go-fuse/v2/fuse"

	"rsbx/internal/proto"
)

// RemoteCachePolicy is the configured remote cache. Targets names the content
// cache (byte ceiling MaxBytes and staleness bound MaxAge per D-V3);
// MetadataTargets names the paths whose positive metadata may be retained for
// MetadataMaxAge (C-19/C-30). Both share MaxBytes. A kind without targets is
// disabled, and an empty policy disables the whole cache object.
type RemoteCachePolicy struct {
	Targets         []string
	MetadataTargets []string
	MaxBytes        int64
	MaxAge          time.Duration
	MetadataMaxAge  time.Duration
}

type cacheTarget struct {
	literal string
	glob    []string
}

func (t cacheTarget) matches(p string) bool {
	if t.literal != "" {
		if t.literal == "/" {
			return strings.HasPrefix(p, "/")
		}
		return p == t.literal || strings.HasPrefix(p, t.literal+"/")
	}
	parts := cacheSegments(p)
	if len(parts) < len(t.glob) {
		return false
	}
	for i, pattern := range t.glob {
		ok, err := path.Match(pattern, parts[i])
		if err != nil || !ok {
			return false
		}
	}
	return true
}

func cacheSegments(p string) []string {
	trimmed := strings.Trim(path.Clean(p), "/")
	if trimmed == "" || trimmed == "." {
		return nil
	}
	return strings.Split(trimmed, "/")
}

// compileRemoteCache validates a policy and compiles its targets. It returns
// nil when no target is configured: default-off means no cache object exists
// and every read follows the C-19 path unchanged.
func compileRemoteCache(p *RemoteCachePolicy) (*contentCache, error) {
	if p == nil {
		return nil, nil
	}
	targets, err := compileCacheTargets("remote cache target", p.Targets)
	if err != nil {
		return nil, err
	}
	metaTargets, err := compileCacheTargets("remote cache metadata target", p.MetadataTargets)
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 && len(metaTargets) == 0 {
		return nil, nil
	}
	if p.MaxBytes <= 0 {
		return nil, fmt.Errorf("remote cache max_bytes must be positive: %d", p.MaxBytes)
	}
	if len(targets) > 0 && p.MaxAge <= time.Second {
		return nil, fmt.Errorf("remote cache max_age must be greater than 1s: %s", p.MaxAge)
	}
	if len(metaTargets) > 0 && p.MetadataMaxAge <= time.Second {
		return nil, fmt.Errorf("remote cache metadata_max_age must be greater than 1s: %s", p.MetadataMaxAge)
	}
	return &contentCache{
		targets:     targets,
		metaTargets: metaTargets,
		maxBytes:    p.MaxBytes,
		maxAge:      p.MaxAge,
		metaMaxAge:  p.MetadataMaxAge,
		entries:     map[string]*contentEntry{},
		meta:        map[metaKey]*metaEntry{},
		now:         time.Now,
	}, nil
}

func compileCacheTargets(label string, rawTargets []string) ([]cacheTarget, error) {
	var targets []cacheTarget
	for _, raw := range rawTargets {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if !strings.HasPrefix(raw, "/") {
			return nil, fmt.Errorf("%s %q is not absolute", label, raw)
		}
		for _, seg := range strings.Split(raw, "/") {
			if seg == ".." {
				return nil, fmt.Errorf("%s %q must not contain ..", label, raw)
			}
		}
		if strings.ContainsAny(raw, "*?[") {
			clean := strings.TrimSuffix(path.Clean(raw), "/")
			parts := cacheSegments(clean)
			for _, seg := range parts {
				if _, err := path.Match(seg, ""); err != nil {
					return nil, fmt.Errorf("%s %q: %w", label, raw, err)
				}
			}
			targets = append(targets, cacheTarget{glob: parts})
			continue
		}
		targets = append(targets, cacheTarget{literal: path.Clean(raw)})
	}
	return targets, nil
}

type contentEntry struct {
	data     []byte
	attr     proto.Attr
	acquired time.Time
	lastUsed uint64
}

// metaKey names one metadata retention entry. Listings are keyed by inode like
// the mount state's listings; path-keyed entries name one resolved path.
type metaKey struct {
	path    string
	listing bool
	id      dirID
}

func metaPathKey(p string) metaKey { return metaKey{path: path.Clean(p)} }

func metaListingKey(id dirID) metaKey { return metaKey{listing: true, id: id} }

// metaEntry accounts one retained metadata item against the shared byte
// budget. The estimate only drives capacity accounting; the metadata itself
// lives in the mount state's retained maps.
type metaEntry struct {
	size     int64
	lastUsed uint64
	expires  time.Time
}

// contentCache is the session-exclusive remote content store. It belongs to
// one mountState and is never shared with another session.
type contentCache struct {
	mu          sync.Mutex
	targets     []cacheTarget
	metaTargets []cacheTarget
	maxBytes    int64
	maxAge      time.Duration
	metaMaxAge  time.Duration
	entries     map[string]*contentEntry
	bytes       int64
	meta        map[metaKey]*metaEntry
	metaBytes   int64
	tick        uint64
	gen         uint64
	disabled    bool
	now         func() time.Time
}

func (c *contentCache) matches(p string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.disabled {
		return false
	}
	return c.matchesLocked(p)
}

func (c *contentCache) matchesLocked(p string) bool {
	p = path.Clean(p)
	for _, t := range c.targets {
		if t.matches(p) {
			return true
		}
	}
	return false
}

// matchesMeta reports whether p is covered by the configured metadata targets
// and caching has not been disabled by a watcher failure or disconnect.
func (c *contentCache) matchesMeta(p string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.disabled {
		return false
	}
	return c.matchesMetaLocked(p)
}

func (c *contentCache) matchesMetaLocked(p string) bool {
	p = path.Clean(p)
	for _, t := range c.metaTargets {
		if t.matches(p) {
			return true
		}
	}
	return false
}

// clockNow reads the injected clock used for metadata retention windows.
func (c *contentCache) clockNow() time.Time {
	if c == nil || c.now == nil {
		return time.Now()
	}
	return c.now()
}

func (c *contentCache) metaMaxAgeDur() time.Duration {
	if c == nil {
		return 0
	}
	return c.metaMaxAge
}

// admitMeta reserves budget for one metadata item. Content and metadata share
// maxBytes under one LRU order, so admitting either kind may evict the least
// recently used item of the other. A false result means the item must not be
// retained at all; its query still succeeds from the remote.
func (c *contentCache) admitMeta(key metaKey, size int64, expires time.Time) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.disabled {
		return false
	}
	if size > c.maxBytes {
		return false
	}
	if old, ok := c.meta[key]; ok {
		c.metaBytes -= old.size
		delete(c.meta, key)
	}
	for c.bytes+c.metaBytes+size > c.maxBytes {
		victimMeta := false
		var mk metaKey
		var mp string
		var oldest uint64
		found := false
		for name, e := range c.entries {
			if !found || e.lastUsed < oldest {
				found, victimMeta, mp, oldest = true, false, name, e.lastUsed
			}
		}
		for k, m := range c.meta {
			if !found || m.lastUsed < oldest {
				found, victimMeta, mk, oldest = true, true, k, m.lastUsed
			}
		}
		if !found {
			return false
		}
		if victimMeta {
			c.removeMetaLocked(mk, c.meta[mk])
		} else {
			c.removeLocked(mp, c.entries[mp])
		}
	}
	if c.meta == nil {
		c.meta = map[metaKey]*metaEntry{}
	}
	c.tick++
	c.meta[key] = &metaEntry{size: size, lastUsed: c.tick, expires: expires}
	c.metaBytes += size
	return true
}

// touchMeta confirms that key still holds budget and has not reached its
// acquisition-relative expiry. A hit refreshes only the LRU order; the expiry
// itself never moves.
func (c *contentCache) touchMeta(key metaKey, now time.Time) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.disabled {
		return false
	}
	entry, ok := c.meta[key]
	if !ok {
		return false
	}
	if !now.Before(entry.expires) {
		c.removeMetaLocked(key, entry)
		return false
	}
	c.tick++
	entry.lastUsed = c.tick
	return true
}

func (c *contentCache) releaseMeta(key metaKey) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if entry, ok := c.meta[key]; ok {
		c.removeMetaLocked(key, entry)
	}
}

func (c *contentCache) removeMetaLocked(key metaKey, entry *metaEntry) {
	delete(c.meta, key)
	c.metaBytes -= entry.size
	if c.metaBytes < 0 {
		c.metaBytes = 0
	}
}

// lookup answers from the session cache only while the entry is younger than
// max-age and the watcher has not disabled caching. Expiry deletes the entry,
// so the caller must revalidate or refetch from the remote.
func (c *contentCache) lookup(p string) ([]byte, proto.Attr, bool) {
	if c == nil {
		return nil, proto.Attr{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.disabled {
		return nil, proto.Attr{}, false
	}
	p = path.Clean(p)
	entry, ok := c.entries[p]
	if !ok {
		return nil, proto.Attr{}, false
	}
	if c.now().Sub(entry.acquired) >= c.maxAge {
		c.removeLocked(p, entry)
		return nil, proto.Attr{}, false
	}
	c.tick++
	entry.lastUsed = c.tick
	return entry.data, entry.attr, true
}

func (c *contentCache) put(p string, data []byte, attr proto.Attr) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.putLocked(p, data, attr)
}

func (c *contentCache) putLocked(p string, data []byte, attr proto.Attr) {
	if c.disabled {
		return
	}
	p = path.Clean(p)
	if !c.matchesLocked(p) {
		return
	}
	if old, ok := c.entries[p]; ok {
		c.removeLocked(p, old)
	}
	if int64(len(data)) > c.maxBytes {
		return
	}
	for c.bytes+c.metaBytes+int64(len(data)) > c.maxBytes {
		victimMeta := false
		var victim string
		var victimKey metaKey
		var oldest uint64
		found := false
		for name, e := range c.entries {
			if !found || e.lastUsed < oldest {
				found, victimMeta, victim, oldest = true, false, name, e.lastUsed
			}
		}
		for k, m := range c.meta {
			if !found || m.lastUsed < oldest {
				found, victimMeta, victimKey, oldest = true, true, k, m.lastUsed
			}
		}
		if !found {
			return
		}
		if victimMeta {
			c.removeMetaLocked(victimKey, c.meta[victimKey])
		} else {
			c.removeLocked(victim, c.entries[victim])
		}
	}
	c.tick++
	c.entries[p] = &contentEntry{data: data, attr: attr, acquired: c.now(), lastUsed: c.tick}
	c.bytes += int64(len(data))
}

// generation names the cache's current validity epoch. A refresh that began
// before an invalidation compares its captured epoch on store, so it can never
// republish a snapshot that was invalidated while the fetch was in flight.
func (c *contentCache) generation() uint64 {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen
}

func (c *contentCache) putIfCurrent(p string, data []byte, attr proto.Attr, gen uint64) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != gen {
		return
	}
	c.putLocked(p, data, attr)
}

func (c *contentCache) removeLocked(p string, entry *contentEntry) {
	delete(c.entries, p)
	c.bytes -= int64(len(entry.data))
	if c.bytes < 0 {
		c.bytes = 0
	}
}

func (c *contentCache) invalidate(p string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	p = path.Clean(p)
	if entry, ok := c.entries[p]; ok {
		c.removeLocked(p, entry)
	}
}

// invalidateIdentity drops every cached name that names the same file inode.
// Hardlink aliases share content, so invalidating only the name used for a
// write would let a prewarmed alias keep serving the old bytes.
func (c *contentCache) invalidateIdentity(dev, ino uint64) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	if dev == 0 && ino == 0 {
		return
	}
	for name, entry := range c.entries {
		if entry.attr.Dev == dev && entry.attr.Ino == ino {
			c.removeLocked(name, entry)
		}
	}
}

func (c *contentCache) hasIdentity(dev, ino uint64) bool {
	if c == nil || (dev == 0 && ino == 0) {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, entry := range c.entries {
		if entry.attr.Dev == dev && entry.attr.Ino == ino {
			return true
		}
	}
	return false
}

func (c *contentCache) namesByIdentity(dev, ino uint64) []string {
	if c == nil || (dev == 0 && ino == 0) {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var names []string
	for name, entry := range c.entries {
		if entry.attr.Dev == dev && entry.attr.Ino == ino {
			names = append(names, name)
		}
	}
	return names
}

func (c *contentCache) matchesAny(paths []string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.disabled {
		return false
	}
	for _, p := range paths {
		if c.matchesLocked(p) {
			return true
		}
	}
	return false
}

func (c *contentCache) invalidateTree(p string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	p = path.Clean(p)
	removed := false
	for name, entry := range c.entries {
		if name == p || strings.HasPrefix(name, p+"/") {
			c.removeLocked(name, entry)
			removed = true
		}
	}
	// A notification for a path that only metadata targets is not evidence
	// about any content entry; leaving gen alone keeps unrelated in-flight
	// content refreshes publishable.
	if removed || c.matchesLocked(p) || c.targetWithinLocked(p) {
		c.gen++
	}
}

// targetWithinLocked reports whether a content target lies at or below p, so a
// notification for p may affect content entries under it.
func (c *contentCache) targetWithinLocked(p string) bool {
	for _, t := range c.targets {
		if t.literal != "" {
			if t.literal == p || strings.HasPrefix(t.literal, p+"/") {
				return true
			}
			continue
		}
		parts := cacheSegments(p)
		if len(parts) > len(t.glob) {
			continue
		}
		ok := true
		for i, seg := range parts {
			if m, err := path.Match(t.glob[i], seg); err != nil || !m {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func (c *contentCache) clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	c.entries = map[string]*contentEntry{}
	c.bytes = 0
	c.meta = map[metaKey]*metaEntry{}
	c.metaBytes = 0
}

// disable permanently stops content caching for this session after a watcher
// failure or disconnect: the contract requires falling back to direct remote
// reads rather than resuming cached answers without observation.
func (c *contentCache) disable() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	c.disabled = true
	c.entries = map[string]*contentEntry{}
	c.bytes = 0
	c.meta = map[metaKey]*metaEntry{}
	c.metaBytes = 0
}

// reconcile invalidates an entry when a fresh remote stat no longer matches
// its attr snapshot. This is what prevents a stat/read version split after
// C-19 metadata expires.
func (c *contentCache) reconcile(p string, attr proto.Attr) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	p = path.Clean(p)
	entry, ok := c.entries[p]
	if ok && !sameContentSnapshot(entry.attr, attr) {
		c.gen++
		c.removeLocked(p, entry)
	}
}

func sameContentSnapshot(a, b proto.Attr) bool {
	return a.Size == b.Size && a.Mtime == b.Mtime && a.MtimeNsec == b.MtimeNsec &&
		a.Ino == b.Ino && a.Dev == b.Dev && kind(a.Mode) == kind(b.Mode)
}

// sameMetaSnapshot compares every attribute a stat can return. Retained
// metadata must be dropped or refreshed on any observed change, including a
// permission, ownership, link count or ctime change that leaves the content
// identity and timestamps untouched.
func sameMetaSnapshot(a, b proto.Attr) bool {
	return a == b
}

func (s *mountState) cacheTarget(p string) bool {
	return s.content.matches(p)
}

func (s *mountState) metaTarget(p string) bool {
	return s.content.matchesMeta(p)
}

// retainedTarget reports whether a path participates in any extended cache,
// so a same-session write must invalidate its retained metadata (C-31).
func (s *mountState) retainedTarget(p string) bool {
	return s.cacheTarget(p) || s.metaTarget(p)
}

func (s *mountState) cacheLookup(p string) ([]byte, proto.Attr, bool) {
	return s.content.lookup(p)
}

func (s *mountState) cacheStore(p string, data []byte, attr proto.Attr) {
	s.content.put(p, data, attr)
}

func (s *mountState) cacheCapacity() int64 {
	if s.content == nil {
		return 0
	}
	return s.content.maxBytes
}

func (s *mountState) cacheEpoch() uint64 {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	return s.epoch
}

// openCachedRemote serves a read-only open of a configured remote file from
// the session content cache. It returns handled=false when the file is larger
// than the cache, so the caller falls back to a direct remote descriptor
// instead of reading the whole file into memory.
func (n *Node) openCachedRemote(p string, flags uint32) (*handle, uint32, syscall.Errno, bool) {
	attr := n.src.attr
	created, volatile := false, false
	if held, ok := n.state.retainedResolve(p); ok && remoteDerived(held) {
		attr = held.attr
	} else {
		sent := n.state.beginRequest()
		fresh, c, v, errno := n.remoteStat(p)
		if errno != 0 {
			n.state.content.invalidate(p)
			return nil, 0, errno, true
		}
		if !sameIdentity(n.src.attr, fresh) {
			n.state.forgetMetaPath(p)
			n.state.content.invalidate(p)
			return nil, 0, syscall.ESTALE, true
		}
		n.state.retainResolve(p, backing{kind: sourceRemote, attr: fresh, readOnly: n.src.readOnly}, c, v, sent)
		attr, created, volatile = fresh, c, v
	}
	if !sameIdentity(n.src.attr, attr) {
		n.state.forgetMetaPath(p)
		n.state.content.invalidate(p)
		return nil, 0, syscall.ESTALE, true
	}
	if data, cachedAttr, ok := n.state.cacheLookup(p); ok {
		if !sameIdentity(n.src.attr, cachedAttr) {
			n.state.forgetMetaPath(p)
			n.state.content.invalidate(p)
			return nil, 0, syscall.ESTALE, true
		}
		if sameContentSnapshot(attr, cachedAttr) {
			return &handle{
				path: p, lay: n.lay, state: n.state, base: cachedAttr, readOnly: true,
				readOnlyOpen: true, cachedBytes: data, cacheAttrs: true,
				cacheEpoch: n.state.cacheEpoch(),
			}, fuse.FOPEN_DIRECT_IO, 0, true
		}
		// The retained attribute set and the cached content describe different
		// versions. Refetch instead of pairing one with the other.
		n.state.content.invalidate(p)
	}
	capacity := n.state.cacheCapacity()
	if capacity <= 0 || attr.Size > uint64(capacity) {
		// One file larger than the cache bypasses it and reads remotely.
		return nil, 0, 0, false
	}
	// Capture both generations before the remote fetch: an invalidation while
	// the bytes are in flight must be able to reject this refresh on return.
	sent := n.state.beginRequest()
	gen := n.state.content.generation()
	data, fresh, err := n.lay.Remote.ReadFile(p)
	if err != nil {
		n.state.content.invalidate(p)
		return nil, 0, errnoFromErr(err), true
	}
	if !sameIdentity(n.src.attr, fresh) {
		n.state.forgetMetaPath(p)
		n.state.content.invalidate(p)
		return nil, 0, syscall.ESTALE, true
	}
	if int64(len(data)) <= capacity {
		n.state.content.putIfCurrent(p, data, fresh, gen)
	}
	n.state.retainResolve(p, backing{kind: sourceRemote, attr: fresh, readOnly: n.src.readOnly}, created, volatile, sent)
	return &handle{
		path: p, lay: n.lay, state: n.state, base: fresh, readOnly: true,
		readOnlyOpen: true, cachedBytes: data, cacheAttrs: true,
		cacheEpoch: n.state.cacheEpoch(),
	}, fuse.FOPEN_DIRECT_IO, 0, true
}
