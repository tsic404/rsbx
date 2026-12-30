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
			existing = mergeRule(existing, rule)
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
	return &Set{
		rules:     out,
		patterns:  mergePatterns(s.patterns, other.patterns),
		resolvers: mergeResolvers(s.resolvers, other.resolvers),
		warnings:  appendWarnings(append([]string(nil), s.warnings...), other.warnings),
	}
}

// mergeRule folds two declarations of the same prefix. Read-only wins, so a
// tree declared read-only anywhere cannot become writable. A literal entry
// also wins over a glob that happened to select the same prefix: the literal
// entry was validated against a specific directory, and keeping that inode is
// the promise this configuration makes. Only a prefix that every declaration
// produced by glob expansion is treated as a dynamic root.
func mergeRule(a, b Rule) Rule {
	return Rule{
		Prefix:   a.Prefix,
		ReadOnly: a.ReadOnly || b.ReadOnly,
		FromGlob: a.FromGlob && b.FromGlob,
	}
}
