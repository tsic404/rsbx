package paths

// With adds the rules from other that are not already present. When both sets
// name the same prefix, read-only wins: a tree declared read-only anywhere
// must never become writable through a second, broader declaration. Prefix
// order is restored so longest-prefix matching survives the merge.
func (s *Set) With(other *Set) *Set {
	if s == nil {
		return other
	}
	if other == nil {
		return s
	}
	byPrefix := make(map[string]Rule, len(s.rules)+len(other.rules))
	order := make([]string, 0, len(s.rules)+len(other.rules))
	add := func(rule Rule) {
		if existing, ok := byPrefix[rule.Prefix]; ok {
			existing.ReadOnly = existing.ReadOnly || rule.ReadOnly
			byPrefix[rule.Prefix] = existing
			return
		}
		byPrefix[rule.Prefix] = rule
		order = append(order, rule.Prefix)
	}
	for _, r := range s.rules {
		add(r)
	}
	for _, r := range other.rules {
		add(r)
	}
	out := make([]Rule, 0, len(order))
	for _, prefix := range order {
		out = append(out, byPrefix[prefix])
	}
	sortRules(out)
	return &Set{rules: out, patterns: mergePatterns(s.patterns, other.patterns)}
}
