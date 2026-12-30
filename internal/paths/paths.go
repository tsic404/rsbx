// Package paths decides which trees the sandbox serves from this machine
// instead of from the daemon.
//
// This is the second half of the policy. The executable list says where a
// program runs; this list says whose files it sees. Matched trees are local
// content: no round trip, no materialisation, no chance of conflicting with the
// daemon, because the daemon is never asked about them.
package paths

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Rule is one configured tree.
type Rule struct {
	// Prefix is the absolute host path, which is also its sandbox path. The
	// two namespaces are kept identical on purpose, so a path a program prints
	// means the same thing anywhere.
	Prefix string
	// ReadOnly marks a tree that must not be modified by the sandbox.
	ReadOnly bool
	// FromGlob records that this prefix was produced by expanding a glob
	// rather than named literally in the configuration. The two are not
	// interchangeable: a literal entry names the directory it was validated
	// against and keeps serving that inode, while a glob-selected tree may be
	// deleted and recreated by name during the session. A prefix named both
	// ways keeps the literal semantics (see mergeRule).
	FromGlob bool
}

// Pattern is one configured glob, kept after expansion so a reader can decide
// about a directory that appears after the configuration was loaded. A
// snapshot of expanded prefixes cannot answer that: the task directory does not
// exist yet when a long-lived process starts.
type Pattern struct {
	// Glob is the absolute pattern as configured, without a trailing separator.
	Glob string
	// Anchor is the longest literal directory before the first glob
	// metacharacter. It is the tree this machine authorizes the pattern to
	// create under; the dynamic root is pinned from it, never from an absolute
	// path re-resolved on this machine.
	Anchor string
	// AnchorResolved is the anchor resolved through this machine's existing
	// symlinks at validation time, with a missing tail rejoined literally. It
	// is the boundary the worker pins: re-resolving at install time would let a
	// symlink planted after validation move the boundary.
	AnchorResolved string
	// ReadOnly marks a tree that must not be modified by the sandbox.
	ReadOnly bool
}

// Set is the resolved list of local trees.
type Set struct {
	rules    []Rule
	patterns []Pattern
	// resolvers are implicit single-file positive rules (/etc/hosts and
	// /etc/resolv.conf). They are read-only local content but not trees: they
	// have no directory descriptor and must not be opened as tree roots.
	resolvers []string
	warnings  []string
}

// New expands globs and validates that each entry is absolute. Missing entries
// are kept: a directory that appears later, such as a mounted toolchain, still
// matches, and nothing breaks while it is absent.
func New(patterns []string, readOnly bool) (*Set, error) {
	var rules []Rule
	var globs []Pattern
	var warnings []string
	add := func(p string, fromGlob bool) {
		p = strings.TrimSuffix(p, "/")
		if p != "" {
			rules = append(rules, Rule{Prefix: p, ReadOnly: readOnly, FromGlob: fromGlob})
		}
	}
	for _, pat := range patterns {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		if !strings.HasPrefix(pat, "/") {
			return nil, fmt.Errorf("path %q is not absolute", pat)
		}
		if !strings.ContainsAny(pat, "*?[") {
			add(filepath.Clean(pat), false)
			continue
		}
		glob := filepath.Clean(strings.TrimSuffix(pat, "/"))
		anchor := patternAnchor(glob)
		resolvedAnchor := anchor
		if real, err := ResolveExisting(anchor); err == nil {
			resolvedAnchor = real
		}
		globs = append(globs, Pattern{Glob: glob, Anchor: anchor, AnchorResolved: resolvedAnchor, ReadOnly: readOnly})
		matches, err := filepath.Glob(pat)
		if err != nil {
			return nil, fmt.Errorf("bad pattern %q: %w", pat, err)
		}
		for _, m := range matches {
			cleaned := filepath.Clean(m)
			if info, err := os.Lstat(cleaned); err != nil || !info.IsDir() {
				warnings = appendWarnings(warnings, []string{NonDirectoryGlobWarning(glob, cleaned)})
				continue
			}
			add(cleaned, true)
		}
	}
	sortRules(rules)
	return &Set{rules: rules, patterns: mergePatterns(nil, globs), warnings: warnings}, nil
}

// NonDirectoryGlobWarning names the rule and the matched path so a reader can
// diagnose a match the policy did not accept without rereading the
// configuration.
func NonDirectoryGlobWarning(glob, matched string) string {
	return fmt.Sprintf("local.paths glob %q matched %s, which is not a directory; ignoring it", glob, matched)
}

// appendWarnings appends src to dst, keeping first occurrences so merged rule
// sets do not report the same match twice.
func appendWarnings(dst, src []string) []string {
	known := make(map[string]struct{}, len(dst))
	for _, warning := range dst {
		known[warning] = struct{}{}
	}
	for _, warning := range src {
		if _, ok := known[warning]; ok {
			continue
		}
		known[warning] = struct{}{}
		dst = append(dst, warning)
	}
	return dst
}

// mergePatterns combines two glob lists, keeping one entry per pattern and
// making a read-only declaration win over a writable one.
func mergePatterns(a, b []Pattern) []Pattern {
	index := make(map[string]int, len(a)+len(b))
	out := make([]Pattern, 0, len(a)+len(b))
	for _, list := range [][]Pattern{a, b} {
		for _, p := range list {
			if i, ok := index[p.Glob]; ok {
				out[i].ReadOnly = out[i].ReadOnly || p.ReadOnly
				if out[i].AnchorResolved == "" {
					out[i].AnchorResolved = p.AnchorResolved
				}
				if out[i].Anchor == "" {
					out[i].Anchor = p.Anchor
				}
				continue
			}
			index[p.Glob] = len(out)
			out = append(out, p)
		}
	}
	return out
}

// patternAnchor names the directory the pattern is pinned from: everything up
// to the first metacharacter, minus a partial component. A pattern that starts
// with a wildcard under the root anchors at "/".
func patternAnchor(glob string) string {
	i := strings.IndexAny(glob, "*?[")
	if i < 0 {
		return filepath.Dir(glob)
	}
	prefix := glob[:i]
	if strings.HasSuffix(prefix, "/") {
		return filepath.Clean(prefix)
	}
	return filepath.Dir(prefix)
}

// Canonical turns the pattern into the coordinate compared against a resolved
// control path or seed. It consumes the frozen AnchorResolved when the session
// rule set already carries one, so the controller's checks and the worker's
// pinned tree use the same boundary; only an unfrozen pattern resolves once for
// the caller. The resolved anchor is a literal path; glob matching stays on the
// original suffix, so a literal directory name containing glob metacharacters
// is never reinterpreted and a root alias cannot produce a malformed
// double-slash prefix.
func (p Pattern) Canonical() Pattern {
	if p.Anchor == "" {
		return p
	}
	real := p.AnchorResolved
	if real == "" {
		// A pattern that was never frozen still has to answer; resolve once
		// for such callers. Session checks always consume the frozen value.
		var err error
		real, err = ResolveExisting(p.Anchor)
		if err != nil {
			return p
		}
	}
	if real == p.Anchor {
		return p
	}
	q := p
	suffix := globSuffix(p.Glob, p.Anchor)
	q.Anchor = real
	q.AnchorResolved = real
	q.Glob = joinLiteralGlob(real, suffix)
	return q
}

// joinLiteralGlob attaches a glob suffix to a literal anchor. The anchor is a
// resolved directory name, so it must not be passed through glob matching; the
// suffix keeps the original pattern syntax.
func joinLiteralGlob(anchor, suffix string) string {
	anchor = filepath.Clean(anchor)
	if suffix == "" {
		return anchor
	}
	if anchor == "/" {
		return "/" + strings.TrimPrefix(suffix, "/")
	}
	return anchor + "/" + strings.TrimPrefix(suffix, "/")
}

// ResolveExisting returns the absolute path with its longest existing prefix
// resolved through this machine's symlinks and the missing tail re-joined. It
// is the coordinate a configured directory will actually have once it exists:
// a rule whose anchor is an alias to a control directory stays an alias only
// while the tail is missing, so comparing the literal spelling would let the
// intersection appear later, when the session itself creates the directory.
//
// Callers that judge daemon paths keep using the literal spelling: resolving a
// remote name on this machine would let a local directory decide what the
// daemon's tree contains.
func ResolveExisting(filename string) (string, error) {
	abs, err := filepath.Abs(filename)
	if err != nil {
		return "", err
	}
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(abs)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !os.IsNotExist(err) || filepath.Dir(abs) == abs {
			return "", fmt.Errorf("resolve %s: %w", filename, err)
		}
		tail = append(tail, filepath.Base(abs))
		abs = filepath.Dir(abs)
	}
}

// Intersects reports whether the pattern could match tree, an ancestor of tree,
// or a path below tree. Glob components never cross a separator, so a match of
// an ancestor (or of tree itself) is an exact path.Match; a match below tree
// needs a strictly deeper pattern whose leading components accept tree's own
// components.
//
// The anchor is a literal directory name: it may contain glob metacharacters
// or be a root alias that resolves to "/". Matching is therefore split at the
// anchor boundary so only the configured suffix is interpreted as a glob.
func (p Pattern) Intersects(tree string) bool {
	if p.Glob == "" || !filepath.IsAbs(tree) {
		return false
	}
	tree = filepath.Clean(tree)
	if tree == "/" {
		return true
	}
	anchor := filepath.Clean(p.Anchor)
	if anchor == "" || anchor == "." {
		anchor = patternAnchor(p.Glob)
	}
	suffix := globSuffix(p.Glob, anchor)
	anchorParts := splitPathParts(anchor)
	suffixParts := splitPathParts(suffix)
	globParts := append(append([]string{}, anchorParts...), suffixParts...)

	// Exact or ancestor match: the whole candidate path must match the pattern.
	for candidate := tree; ; candidate = filepath.Dir(candidate) {
		if matchLiteralGlob(anchorParts, suffixParts, splitPathParts(candidate)) {
			return true
		}
		if candidate == "/" {
			break
		}
	}

	// Descendant match: the pattern must be strictly deeper than tree and its
	// leading components must accept every component of tree.
	treeParts := splitPathParts(tree)
	if len(globParts) <= len(treeParts) {
		return false
	}
	for i := range treeParts {
		if i < len(anchorParts) {
			if treeParts[i] != anchorParts[i] {
				return false
			}
			continue
		}
		hit, err := path.Match(globParts[i], treeParts[i])
		if err != nil || !hit {
			return false
		}
	}
	return true
}

// MayMatchBelow reports whether the pattern can match a path strictly below
// tree. A directory can hold names the pattern claims only in that case, so
// callers use it to decide whether the daemon's listing must be consulted.
func (p Pattern) MayMatchBelow(tree string) bool {
	if p.Glob == "" || !filepath.IsAbs(tree) {
		return false
	}
	tree = filepath.Clean(tree)
	anchor := filepath.Clean(p.Anchor)
	if anchor == "" || anchor == "." {
		anchor = patternAnchor(p.Glob)
	}
	suffix := globSuffix(p.Glob, anchor)
	anchorParts := splitPathParts(anchor)
	suffixParts := splitPathParts(suffix)
	globParts := append(append([]string{}, anchorParts...), suffixParts...)
	treeParts := splitPathParts(tree)
	if len(globParts) <= len(treeParts) {
		return false
	}
	for i := range treeParts {
		if i < len(anchorParts) {
			if treeParts[i] != anchorParts[i] {
				return false
			}
			continue
		}
		hit, err := path.Match(globParts[i], treeParts[i])
		if err != nil || !hit {
			return false
		}
	}
	return true
}

func globSuffix(glob, anchor string) string {
	glob = filepath.Clean(glob)
	anchor = filepath.Clean(anchor)
	if anchor == "/" {
		return strings.TrimPrefix(glob, "/")
	}
	if glob == anchor {
		return ""
	}
	prefix := anchor + "/"
	if strings.HasPrefix(glob, prefix) {
		return strings.TrimPrefix(glob, prefix)
	}
	return strings.TrimPrefix(glob, anchor)
}

func splitPathParts(p string) []string {
	p = filepath.Clean(p)
	if p == "/" || p == "." || p == "" {
		return nil
	}
	return strings.Split(strings.TrimPrefix(p, "/"), "/")
}

func matchLiteralGlob(anchorParts, suffixParts, candidateParts []string) bool {
	globParts := make([]string, 0, len(anchorParts)+len(suffixParts))
	globParts = append(globParts, anchorParts...)
	globParts = append(globParts, suffixParts...)
	if len(globParts) != len(candidateParts) {
		return false
	}
	for i := range globParts {
		if i < len(anchorParts) {
			if globParts[i] != candidateParts[i] {
				return false
			}
			continue
		}
		hit, err := path.Match(globParts[i], candidateParts[i])
		if err != nil || !hit {
			return false
		}
	}
	return true
}

// sortRules puts the longest prefix first, so a nested entry is considered
// before the tree that contains it.
func sortRules(rules []Rule) {
	sort.SliceStable(rules, func(i, j int) bool {
		if len(rules[i].Prefix) != len(rules[j].Prefix) {
			return len(rules[i].Prefix) > len(rules[j].Prefix)
		}
		return rules[i].Prefix < rules[j].Prefix
	})
}

// WithReadOnly marks the named prefixes read-only, keeping the order of the
// set so longest-prefix matching still wins.
func (s *Set) WithReadOnly(ro map[string]bool) *Set {
	if s == nil {
		return nil
	}
	out := make([]Rule, 0, len(s.rules))
	for _, r := range s.rules {
		r.ReadOnly = ro[r.Prefix]
		out = append(out, r)
	}
	sortRules(out)
	return &Set{
		rules:     out,
		patterns:  s.patterns,
		resolvers: append([]string(nil), s.resolvers...),
		warnings:  append([]string(nil), s.warnings...),
	}
}

// Match reports whether p belongs to a local tree, and whether it is read-only.
func (s *Set) Match(p string) (local, readOnly bool) {
	if s == nil || !strings.HasPrefix(p, "/") {
		return false, false
	}
	clean := filepath.Clean(p)
	for _, resolver := range s.resolvers {
		if clean == resolver {
			return true, true
		}
	}
	for _, r := range s.rules {
		if clean == r.Prefix || strings.HasPrefix(clean, r.Prefix+"/") {
			return true, r.ReadOnly
		}
	}
	return false, false
}

// IsLocal reports whether p is served from this machine.
func (s *Set) IsLocal(p string) bool {
	ok, _ := s.Match(p)
	return ok
}

// Writable reports whether the sandbox may modify p.
func (s *Set) Writable(p string) bool {
	ok, ro := s.Match(p)
	return ok && !ro
}

// Roots returns every configured prefix, longest first.
func (s *Set) Roots() []string {
	if s == nil {
		return nil
	}
	out := make([]string, 0, len(s.rules))
	for _, r := range s.rules {
		out = append(out, r.Prefix)
	}
	return out
}

// GlobRoots returns the prefixes a glob selected and no literal entry also
// names. Those trees follow their name: the session may delete the directory
// and create it again, and the new inode is what the rule covers. Anything
// else was named literally and keeps the inode it was validated against.
func (s *Set) GlobRoots() []string {
	if s == nil {
		return nil
	}
	var out []string
	for _, r := range s.rules {
		if r.FromGlob {
			out = append(out, r.Prefix)
		}
	}
	return out
}

// ReadOnlyRoots returns the prefixes that must be mounted read-only.
func (s *Set) ReadOnlyRoots() []string {
	if s == nil {
		return nil
	}
	var out []string
	for _, r := range s.rules {
		if r.ReadOnly {
			out = append(out, r.Prefix)
		}
	}
	return out
}

// WithResolvedAnchors returns the set with every pattern's anchor resolved
// against this machine right now. A session calls it when its rule set is
// frozen, so the boundary that was checked against the control directories is
// the exact boundary the worker pins later.
func (s *Set) WithResolvedAnchors() *Set {
	if s == nil {
		return nil
	}
	patterns := append([]Pattern(nil), s.patterns...)
	for i := range patterns {
		if patterns[i].Anchor == "" {
			continue
		}
		if real, err := ResolveExisting(patterns[i].Anchor); err == nil {
			patterns[i].AnchorResolved = real
		}
	}
	return &Set{
		rules:     s.rules,
		patterns:  patterns,
		resolvers: append([]string(nil), s.resolvers...),
		warnings:  append([]string(nil), s.warnings...),
	}
}

// WithPatterns returns the set with additional glob rules. It is used where a
// frozen root list has to keep the globs the view still evaluates: the roots
// were expanded once, but a directory created later is only reachable through
// its pattern.
func (s *Set) WithPatterns(patterns []Pattern) *Set {
	if s == nil {
		return &Set{patterns: mergePatterns(nil, patterns)}
	}
	return &Set{
		rules:     s.rules,
		patterns:  mergePatterns(s.patterns, patterns),
		resolvers: append([]string(nil), s.resolvers...),
		warnings:  append([]string(nil), s.warnings...),
	}
}

// Patterns returns the configured globs, in first-seen order.
func (s *Set) Patterns() []Pattern {
	if s == nil {
		return nil
	}
	return append([]Pattern(nil), s.patterns...)
}

// Warnings returns the matches a glob rejected because they are not
// directories. The caller decides how to surface them.
func (s *Set) Warnings() []string {
	if s == nil {
		return nil
	}
	return append([]string(nil), s.warnings...)
}

// DefaultResolverPaths are the resolver files that localize by default. They
// are single files: matching is exact, never a subtree.
func DefaultResolverPaths() []string {
	return []string{"/etc/hosts", "/etc/resolv.conf"}
}

// WithResolvers returns the set with the named implicit resolver paths added.
func (s *Set) WithResolvers(paths []string) *Set {
	if s == nil {
		s = &Set{}
	}
	return &Set{
		rules:     s.rules,
		patterns:  s.patterns,
		resolvers: mergeResolvers(s.resolvers, paths),
		warnings:  append([]string(nil), s.warnings...),
	}
}

// Resolvers returns the implicit resolver paths in canonical order.
func (s *Set) Resolvers() []string {
	if s == nil {
		return nil
	}
	return append([]string(nil), s.resolvers...)
}

func mergeResolvers(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	var out []string
	for _, list := range [][]string{a, b} {
		for _, p := range list {
			p = strings.TrimSpace(p)
			if p == "" || !strings.HasPrefix(p, "/") {
				continue
			}
			p = filepath.Clean(p)
			if seen[p] {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}
