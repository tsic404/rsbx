package sandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"rsbx/internal/config"
	"rsbx/internal/paths"
)

// CheckResult is the JSON document emitted by `rsbx check --config`. It is a
// snapshot of the checks only: nothing is mounted, created or contacted.
type CheckResult struct {
	Config string       `json:"config"`
	Paths  []CheckPath  `json:"paths"`
	Errors []CheckError `json:"errors"`
}

// CheckPath is one declared or glob-matched path and its final C-6 source.
type CheckPath struct {
	Path        string `json:"path"`
	Source      string `json:"source"`
	ReadOnly    bool   `json:"read_only"`
	Exists      *bool  `json:"exists"`
	MatchStatus string `json:"match_status"`
}

// CheckError is one problem that makes the check exit non-zero.
type CheckError struct {
	Field   string  `json:"field"`
	Path    *string `json:"path"`
	Kind    string  `json:"kind"`
	Message string  `json:"message"`
}

// Check implements the read-only C-30 preflight. It runs the same syntax,
// normalization, source and read-only decisions as a session start without
// opening a session, creating local roots or dialling the daemon.
func Check(configPath string) CheckResult {
	res := CheckResult{Paths: []CheckPath{}, Errors: []CheckError{}}
	abs, err := filepath.Abs(configPath)
	if err != nil {
		res.Config = configPath
		res.addError("config", nil, "io", err.Error())
		return res
	}
	abs = filepath.Clean(abs)
	res.Config = abs
	data, err := os.ReadFile(abs)
	if err != nil {
		res.addReadError("config", nil, err, fmt.Sprintf("configuration file %s", abs))
		return res
	}
	cfg, err := config.Parse(string(data))
	if err != nil {
		res.addError("config", nil, "syntax", err.Error())
		return res
	}
	if entry := cfg.Local.Entry; entry != "" && !strings.HasPrefix(entry, "/") {
		res.addError("local.entry", nil, "syntax", fmt.Sprintf("local.entry must be an absolute path: %q", entry))
	}
	local, err := paths.New(cfg.Local.Paths, false)
	if err != nil {
		res.addError("local.paths", nil, "syntax", err.Error())
	}
	machine, err := paths.New(cfg.Local.ReadOnlyPaths, true)
	if err != nil {
		res.addError("local.read_only_paths", nil, "syntax", err.Error())
	}
	excludes, err := paths.NewExclusions(cfg.Local.ExcludePaths)
	if err != nil {
		res.addError("local.exclude_paths", nil, "syntax", err.Error())
	}
	if len(res.Errors) > 0 {
		return res
	}
	eval := newSourceEvaluator(cfg, local, machine, excludes)
	seen := map[string]bool{}
	addPath := func(p CheckPath) {
		key := p.Path + "\x00" + p.MatchStatus
		if seen[key] {
			return
		}
		seen[key] = true
		res.Paths = append(res.Paths, p)
	}
	addLiteral := func(field, raw string, typeCheck bool) {
		clean := filepath.Clean(strings.TrimSpace(raw))
		loc, ro := eval.decision(clean)
		if !loc {
			addPath(CheckPath{Path: clean, Source: "remote", MatchStatus: "declaration"})
			return
		}
		rec := CheckPath{Path: clean, Source: "local", ReadOnly: ro, MatchStatus: "declaration"}
		if typeCheck && reservedConflict(clean) {
			res.addError(field, &clean, "reserved_path", fmt.Sprintf("%s entry %q conflicts with a reserved sandbox path", field, clean))
		}
		exists := false
		info, err := os.Lstat(clean)
		switch {
		case err == nil:
			exists = true
			if typeCheck && !info.IsDir() {
				res.addError(field, &clean, "source_conflict", fmt.Sprintf("%s entry %q exists and is not a directory", field, clean))
			}
		case errors.Is(err, fs.ErrNotExist):
		default:
			res.addReadError(field, &clean, err, fmt.Sprintf("%s entry %q", field, clean))
		}
		rec.Exists = &exists
		addPath(rec)
	}
	addGlob := func(field, raw string) {
		glob := filepath.Clean(strings.TrimSuffix(strings.TrimSpace(raw), "/"))
		matches, err := filepath.Glob(glob)
		if err != nil {
			res.addError(field, &glob, "syntax", err.Error())
			return
		}
		status := "no_match"
		if len(matches) > 0 {
			status = "declaration"
		}
		decl := CheckPath{Path: glob, Source: "remote", MatchStatus: status}
		if loc, ro := eval.decision(glob); loc {
			decl.Source = "local"
			decl.ReadOnly = ro
		}
		addPath(decl)
		if field == "local.paths" || field == "local.read_only_paths" {
			set := local
			if field == "local.read_only_paths" {
				set = machine
			}
			for _, pat := range set.Patterns() {
				if pat.Glob == glob && patternReservedConflict(pat) {
					res.addError(field, &glob, "reserved_path", fmt.Sprintf("%s pattern %q conflicts with a reserved sandbox path", field, glob))
				}
			}
		}
		for _, m := range matches {
			clean := filepath.Clean(m)
			info, err := os.Lstat(clean)
			if err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					res.addReadError(field, &clean, err, fmt.Sprintf("%s match %q", field, clean))
				}
				continue
			}
			rec := CheckPath{Path: clean, Source: "remote", MatchStatus: "matched"}
			loc, ro := eval.decision(clean)
			if !info.IsDir() {
				rec.MatchStatus = "ignored_non_directory"
				// C-6: a non-directory glob match is ignored and decided by the
				// remaining rules, so the declaring pattern itself must not count.
				loc, ro = eval.decisionIgnoring(clean, glob)
			}
			if loc {
				exists := true
				rec.Source = "local"
				rec.ReadOnly = ro
				rec.Exists = &exists
			}
			addPath(rec)
		}
	}
	for _, raw := range cfg.Local.Paths {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.ContainsAny(raw, "*?[") {
			addGlob("local.paths", raw)
			continue
		}
		addLiteral("local.paths", raw, true)
	}
	for _, raw := range cfg.Local.ReadOnlyPaths {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.ContainsAny(raw, "*?[") {
			addGlob("local.read_only_paths", raw)
			continue
		}
		addLiteral("local.read_only_paths", raw, true)
	}
	for _, raw := range cfg.Local.ExcludePaths {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.ContainsAny(raw, "*?[") {
			addGlob("local.exclude_paths", raw)
			continue
		}
		addLiteral("local.exclude_paths", raw, false)
	}
	if cfg.Local.LocalizeResolver {
		for _, rp := range paths.DefaultResolverPaths() {
			rec := CheckPath{Path: rp, Source: "remote", MatchStatus: "declaration"}
			if loc, ro := eval.decision(rp); loc {
				rec.Source = "local"
				rec.ReadOnly = ro
				exists := false
				if _, err := os.Stat(rp); err == nil {
					exists = true
				} else if !errors.Is(err, fs.ErrNotExist) {
					res.addReadError("local.localize_resolver", &rp, err, fmt.Sprintf("resolver path %q", rp))
				}
				rec.Exists = &exists
			}
			addPath(rec)
		}
	}
	for _, raw := range append(append([]string{}, cfg.RemoteCache.Targets...), cfg.RemoteCache.MetadataTargets...) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		clean := path.Clean(raw)
		if strings.ContainsAny(clean, "*?[") {
			clean = strings.TrimSuffix(clean, "/")
		}
		rec := CheckPath{Path: clean, Source: "remote", MatchStatus: "declaration"}
		if loc, ro := eval.decision(clean); loc {
			rec.Source = "local"
			rec.ReadOnly = ro
			exists := false
			if _, err := os.Lstat(clean); err == nil {
				exists = true
			} else if !errors.Is(err, fs.ErrNotExist) {
				res.addReadError("remote_cache", &clean, err, fmt.Sprintf("cache target %q", clean))
			}
			rec.Exists = &exists
		}
		addPath(rec)
	}
	return res
}

func (r *CheckResult) addError(field string, p *string, kind, message string) {
	r.Errors = append(r.Errors, CheckError{Field: field, Path: p, Kind: kind, Message: message})
}

func (r *CheckResult) addReadError(field string, p *string, err error, subject string) {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		r.addError(field, p, "config_missing", fmt.Sprintf("%s does not exist", subject))
	case errors.Is(err, fs.ErrPermission):
		r.addError(field, p, "permission", err.Error())
	default:
		r.addError(field, p, "io", err.Error())
	}
}

// sourceEvaluator reproduces the session's C-6 source and read-only decisions
// from configuration alone, without opening trees or contacting the daemon.
type sourceEvaluator struct {
	positive   []evalRule
	patterns   []paths.Pattern
	excludes   []paths.Exclusion
	excludeSet map[string]bool
}

type evalRule struct {
	prefix   string
	depth    int
	readOnly bool
	exact    bool
}

func newSourceEvaluator(cfg *config.Config, local, machine *paths.Set, excludes *paths.Exclusions) *sourceEvaluator {
	e := &sourceEvaluator{excludeSet: map[string]bool{}}
	addLiteralRules := func(entries []string, readOnly bool) {
		for _, raw := range entries {
			raw = strings.TrimSpace(raw)
			if raw == "" || strings.ContainsAny(raw, "*?[") {
				continue
			}
			prefix := strings.TrimSuffix(filepath.Clean(raw), "/")
			if prefix == "" {
				continue
			}
			e.positive = append(e.positive, evalRule{prefix: prefix, depth: checkDepth(prefix), readOnly: readOnly})
		}
	}
	addLiteralRules(cfg.Local.Paths, false)
	addLiteralRules(cfg.Local.ReadOnlyPaths, true)
	for _, set := range []*paths.Set{local, machine} {
		if set == nil {
			continue
		}
		e.patterns = append(e.patterns, set.Patterns()...)
	}
	if cfg.Local.LocalizeResolver {
		for _, rp := range paths.DefaultResolverPaths() {
			e.positive = append(e.positive, evalRule{prefix: rp, depth: checkDepth(rp), readOnly: true, exact: true})
		}
	}
	if excludes != nil {
		for _, ex := range excludes.Patterns() {
			e.excludes = append(e.excludes, ex)
			if !ex.Glob {
				e.excludeSet[ex.Path] = true
			}
		}
	}
	return e
}

func checkDepth(p string) int {
	p = path.Clean(p)
	if p == "/" || p == "." || p == "" {
		return 0
	}
	return strings.Count(p, "/")
}

func ruleCovers(prefix, filename string) bool {
	if prefix == "/" {
		return strings.HasPrefix(filename, "/")
	}
	return filename == prefix || strings.HasPrefix(filename, prefix+"/")
}

func (e *sourceEvaluator) positiveFor(p string) (int, bool, bool) {
	return e.positiveForSkipping(p, "")
}

func (e *sourceEvaluator) positiveForSkipping(p, skipGlob string) (int, bool, bool) {
	depth, readOnly, ok := 0, false, false
	consider := func(d int, ro bool) {
		if !ok || d > depth {
			depth, readOnly, ok = d, ro, true
		} else if d == depth {
			readOnly = readOnly || ro
		}
	}
	for _, rule := range e.positive {
		if rule.exact {
			if p == rule.prefix {
				consider(rule.depth, rule.readOnly)
			}
			continue
		}
		if ruleCovers(rule.prefix, p) {
			consider(rule.depth, rule.readOnly)
		}
	}
	clean := path.Clean(p)
	for _, pat := range e.patterns {
		if skipGlob != "" && pat.Glob == skipGlob {
			continue
		}
		candidate := clean
		for {
			if hit, err := path.Match(pat.Glob, candidate); err == nil && hit {
				consider(checkDepth(candidate), pat.ReadOnly)
				break
			}
			if candidate == "/" || candidate == "." || candidate == "" {
				break
			}
			candidate = path.Dir(candidate)
		}
	}
	return depth, readOnly, ok
}

func (e *sourceEvaluator) exclusionDepth(p string) (int, bool) {
	if len(e.excludes) == 0 {
		return 0, false
	}
	candidate := path.Clean(p)
	for {
		if e.excludeSet[candidate] {
			return checkDepth(candidate), true
		}
		for _, ex := range e.excludes {
			if !ex.Glob {
				continue
			}
			if hit, err := path.Match(ex.Path, candidate); err == nil && hit {
				return checkDepth(candidate), true
			}
		}
		if candidate == "/" {
			return 0, false
		}
		candidate = path.Dir(candidate)
	}
}

func (e *sourceEvaluator) anyReadOnly(p string) bool {
	return e.anyReadOnlySkipping(p, "")
}

func (e *sourceEvaluator) anyReadOnlySkipping(p, skipGlob string) bool {
	for _, rule := range e.positive {
		if !rule.readOnly {
			continue
		}
		if rule.exact {
			if p == rule.prefix {
				return true
			}
			continue
		}
		if ruleCovers(rule.prefix, p) {
			return true
		}
	}
	for _, pat := range e.patterns {
		if !pat.ReadOnly || (skipGlob != "" && pat.Glob == skipGlob) {
			continue
		}
		candidate := path.Clean(p)
		for {
			if hit, err := path.Match(pat.Glob, candidate); err == nil && hit {
				return true
			}
			if candidate == "/" {
				break
			}
			candidate = path.Dir(candidate)
		}
	}
	return false
}

func (e *sourceEvaluator) decision(p string) (local, readOnly bool) {
	return e.decisionIgnoring(p, "")
}

// decisionIgnoring answers C-6 with one glob pattern removed from the positive
// rules, for a match that pattern ignored as a non-directory entry.
func (e *sourceEvaluator) decisionIgnoring(p, skipGlob string) (local, readOnly bool) {
	depth, ro, ok := e.positiveForSkipping(p, skipGlob)
	if !ok {
		return false, false
	}
	exc, excluded := e.exclusionDepth(p)
	if excluded && exc >= depth {
		return false, false
	}
	if excluded && e.anyReadOnlySkipping(p, skipGlob) {
		ro = true
	}
	return true, ro
}

// reservedConflict reports whether a declared local path would claim or be
// shadowed by a synthetic mount point the launcher owns.
func reservedConflict(p string) bool {
	p = path.Clean(p)
	for _, s := range synthetic {
		if p == s || strings.HasPrefix(p, s+"/") || strings.HasPrefix(s, p+"/") {
			return true
		}
	}
	return false
}

func patternReservedConflict(pat paths.Pattern) bool {
	for _, s := range synthetic {
		if pat.Intersects(s) || pat.Canonical().Intersects(s) {
			return true
		}
	}
	return false
}

// validateLiteralRoots rejects an existing non-directory that a literal local
// declaration finally claims as a root (C-6). Excluded entries belong to the
// daemon and are not inspected here.
func validateLiteralRoots(cfg *config.Config, local, machine *paths.Set, excludes *paths.Exclusions) error {
	eval := newSourceEvaluator(cfg, local, machine, excludes)
	groups := []struct {
		field   string
		entries []string
	}{
		{"local.paths", cfg.Local.Paths},
		{"local.read_only_paths", cfg.Local.ReadOnlyPaths},
	}
	for _, group := range groups {
		for _, raw := range group.entries {
			raw = strings.TrimSpace(raw)
			if raw == "" || strings.ContainsAny(raw, "*?[") {
				continue
			}
			clean := filepath.Clean(raw)
			if loc, _ := eval.decision(clean); !loc {
				continue
			}
			info, err := os.Lstat(clean)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				return fmt.Errorf("%s entry %q: %w", group.field, clean, err)
			}
			if !info.IsDir() {
				return fmt.Errorf("%s entry %q exists and is not a directory", group.field, clean)
			}
		}
	}
	return nil
}
