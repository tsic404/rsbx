package paths

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"
)

// Exclusion is one local.exclude_paths entry: a path the daemon answers even
// though a local tree covers it.
type Exclusion struct {
	// Path is the normalized configured path. Glob entries keep their pattern
	// syntax; literal entries are exact names.
	Path string
	// Glob marks an entry that uses glob syntax and must be matched component
	// by component rather than compared as a literal.
	Glob bool
	// Anchor and AnchorResolved mirror Pattern, so a frozen session keeps the
	// boundary resolved at configuration time.
	Anchor         string
	AnchorResolved string
}

// Exclusions is the resolved list of remote exceptions.
type Exclusions struct {
	patterns []Exclusion
	roots    []string
}

// NewExclusions validates and expands local.exclude_paths. A glob exception
// attaches the literal suffix after its last wildcard component to every
// match, so a path this machine does not have yet stays named.
func NewExclusions(patterns []string) (*Exclusions, error) {
	e := &Exclusions{}
	seenRoot := make(map[string]bool)
	addRoot := func(root string) {
		root = strings.TrimSuffix(root, "/")
		if root == "" || seenRoot[root] {
			return
		}
		seenRoot[root] = true
		e.roots = append(e.roots, root)
	}
	addPattern := func(ex Exclusion) {
		for _, existing := range e.patterns {
			if existing.Path == ex.Path {
				return
			}
		}
		e.patterns = append(e.patterns, ex)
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
			clean := filepath.Clean(pat)
			addPattern(Exclusion{Path: clean, Anchor: filepath.Dir(clean)})
			addRoot(clean)
			continue
		}
		glob := filepath.Clean(strings.TrimSuffix(pat, "/"))
		anchor := patternAnchor(glob)
		resolvedAnchor := anchor
		if real, err := ResolveExisting(anchor); err == nil {
			resolvedAnchor = real
		}
		matches, err := expandExclusionRoots(glob)
		if err != nil {
			return nil, fmt.Errorf("bad pattern %q: %w", pat, err)
		}
		for _, m := range matches {
			addRoot(m)
		}
		addPattern(Exclusion{Path: glob, Glob: true, Anchor: anchor, AnchorResolved: resolvedAnchor})
	}
	return e, nil
}

// expandExclusionRoots matches the leading glob up to the last wildcard
// component and rejoins the literal tail, which need not exist on this
// machine: a match only has to name the prefix the daemon will answer.
func expandExclusionRoots(glob string) ([]string, error) {
	parts := splitPathParts(glob)
	last := -1
	for i, part := range parts {
		if strings.ContainsAny(part, "*?[") {
			last = i
		}
	}
	if last < 0 {
		return nil, nil
	}
	head := "/" + path.Join(parts[:last+1]...)
	tail := parts[last+1:]
	matches, err := filepath.Glob(head)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, path.Join(append([]string{m}, tail...)...))
	}
	return out, nil
}

// Patterns returns the configured exceptions in declaration order.
func (e *Exclusions) Patterns() []Exclusion {
	if e == nil {
		return nil
	}
	return append([]Exclusion(nil), e.patterns...)
}

// Roots returns the prefixes expanded at configuration time.
func (e *Exclusions) Roots() []string {
	if e == nil {
		return nil
	}
	return append([]string(nil), e.roots...)
}

// With merges two exception lists, keeping one entry per configured path.
func (e *Exclusions) With(other *Exclusions) *Exclusions {
	if e == nil {
		return other
	}
	if other == nil {
		return e
	}
	out := &Exclusions{
		patterns: append([]Exclusion(nil), e.patterns...),
		roots:    append([]string(nil), e.roots...),
	}
	for _, ex := range other.patterns {
		found := false
		for _, existing := range out.patterns {
			if existing.Path == ex.Path {
				found = true
				break
			}
		}
		if !found {
			out.patterns = append(out.patterns, ex)
		}
	}
	for _, root := range other.roots {
		found := false
		for _, existing := range out.roots {
			if existing == root {
				found = true
				break
			}
		}
		if !found {
			out.roots = append(out.roots, root)
		}
	}
	return out
}
