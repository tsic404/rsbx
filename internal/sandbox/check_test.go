package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func tomlStrings(items []string) string {
	quoted := make([]string, len(items))
	for i, item := range items {
		quoted[i] = strconv.Quote(item)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

func writeCheckConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func literalPathsConfig(paths []string, extra string) string {
	body := "[local]\nlocalize_resolver = false\npaths = " + tomlStrings(paths) + "\n"
	return body + extra
}

func checkRecord(t *testing.T, res CheckResult, p, status string) CheckPath {
	t.Helper()
	var found []CheckPath
	for _, rec := range res.Paths {
		if rec.Path == p && rec.MatchStatus == status {
			found = append(found, rec)
		}
	}
	if len(found) != 1 {
		t.Fatalf("records for %s (%s) = %v, want exactly one", p, status, found)
	}
	return found[0]
}

func checkError(t *testing.T, res CheckResult, field, p, kind string) CheckError {
	t.Helper()
	for _, err := range res.Errors {
		if err.Field != field || err.Kind != kind {
			continue
		}
		if p == "" && err.Path == nil {
			return err
		}
		if err.Path != nil && *err.Path == p {
			return err
		}
	}
	t.Fatalf("missing error field=%s path=%q kind=%s in %+v", field, p, kind, res.Errors)
	return CheckError{}
}

func TestCheck__LiteralLocalPathDeclarationMatrix(t *testing.T) {
	base := t.TempDir()
	tree := filepath.Join(base, "tree")
	if err := os.Mkdir(tree, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	targetDir := filepath.Join(base, "target-dir")
	if err := os.Mkdir(targetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "link-dir")
	if err := os.Symlink(targetDir, linkDir); err != nil {
		t.Fatal(err)
	}
	linkFile := filepath.Join(base, "link-file")
	if err := os.Symlink(file, linkFile); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(base, "dangling")
	if err := os.Symlink(filepath.Join(base, "absent-target"), dangling); err != nil {
		t.Fatal(err)
	}
	loopA := filepath.Join(base, "loop-a")
	loopB := filepath.Join(base, "loop-b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		path     string
		exists   bool
		conflict bool
	}{
		{"existing directory", tree, true, false},
		{"missing path", filepath.Join(base, "missing"), false, false},
		{"regular file", file, true, true},
		{"symlink to directory", linkDir, true, true},
		{"symlink to file", linkFile, true, true},
		{"dangling symlink", dangling, true, true},
		{"symlink loop", loopA, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := writeCheckConfig(t, literalPathsConfig([]string{tc.path}, ""))
			res := Check(cfg)
			if res.Config != cfg {
				t.Fatalf("config = %q, want %q", res.Config, cfg)
			}
			rec := checkRecord(t, res, tc.path, "declaration")
			if rec.Source != "local" || rec.ReadOnly || rec.Exists == nil || *rec.Exists != tc.exists {
				t.Fatalf("record = %+v, want local writable exists=%v", rec, tc.exists)
			}
			if len(res.Paths) != 1 {
				t.Fatalf("paths = %+v, want only the declared root", res.Paths)
			}
			if tc.conflict {
				if len(res.Errors) != 1 {
					t.Fatalf("errors = %+v, want exactly one source_conflict", res.Errors)
				}
				checkError(t, res, "local.paths", tc.path, "source_conflict")
			} else if len(res.Errors) != 0 {
				t.Fatalf("errors = %+v, want none", res.Errors)
			}
		})
	}
}

func TestCheck__ExcludedLiteralDeclarationResolvesRemote(t *testing.T) {
	base := t.TempDir()
	file := filepath.Join(base, "a")
	if err := os.WriteFile(file, []byte("host"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "dir")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		path string
	}{
		{"regular file", file},
		{"symlink to directory", link},
	} {
		t.Run(tc.name, func(t *testing.T) {
			extra := "exclude_paths = " + tomlStrings([]string{tc.path}) + "\n"
			cfg := writeCheckConfig(t, literalPathsConfig([]string{tc.path}, extra))
			res := Check(cfg)
			if len(res.Errors) != 0 {
				t.Fatalf("errors = %+v, want none", res.Errors)
			}
			if len(res.Paths) != 1 {
				t.Fatalf("paths = %+v, want one declaration record", res.Paths)
			}
			rec := res.Paths[0]
			if rec.Path != tc.path || rec.Source != "remote" || rec.ReadOnly || rec.Exists != nil || rec.MatchStatus != "declaration" {
				t.Fatalf("record = %+v, want remote read_only=false exists=null declaration", rec)
			}
		})
	}
}

func TestCheck__GlobMatchStatusAndDeduplication(t *testing.T) {
	base := t.TempDir()
	g := filepath.Join(base, "g")
	if err := os.Mkdir(g, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"dir1", "dir2"} {
		if err := os.Mkdir(filepath.Join(g, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(g, "file"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(g, "dir1"), filepath.Join(g, "link")); err != nil {
		t.Fatal(err)
	}
	glob := filepath.Join(g, "*")
	none := filepath.Join(base, "none", "*")

	t.Run("non-directory matches fall back to remaining rules", func(t *testing.T) {
		cfg := writeCheckConfig(t, literalPathsConfig([]string{glob, none}, ""))
		res := Check(cfg)
		if len(res.Errors) != 0 {
			t.Fatalf("errors = %+v, want none", res.Errors)
		}
		decl := checkRecord(t, res, glob, "declaration")
		if decl.Exists != nil {
			t.Fatalf("glob declaration exists = %v, want null", *decl.Exists)
		}
		checkRecord(t, res, none, "no_match")
		for _, name := range []string{"dir1", "dir2"} {
			rec := checkRecord(t, res, filepath.Join(g, name), "matched")
			if rec.Source != "local" || rec.Exists == nil || !*rec.Exists {
				t.Fatalf("%s record = %+v, want local exists=true", name, rec)
			}
		}
		for _, name := range []string{"file", "link"} {
			rec := checkRecord(t, res, filepath.Join(g, name), "ignored_non_directory")
			if rec.Source != "remote" || rec.Exists != nil {
				t.Fatalf("%s record = %+v, want remote exists=null", name, rec)
			}
		}
	})

	t.Run("literal declaration claims ignored match", func(t *testing.T) {
		cfg := writeCheckConfig(t, literalPathsConfig([]string{g, glob}, ""))
		res := Check(cfg)
		if len(res.Errors) != 0 {
			t.Fatalf("errors = %+v, want none", res.Errors)
		}
		for _, name := range []string{"file", "link"} {
			rec := checkRecord(t, res, filepath.Join(g, name), "ignored_non_directory")
			if rec.Source != "local" || rec.Exists == nil || !*rec.Exists {
				t.Fatalf("%s record = %+v, want local exists=true", name, rec)
			}
		}
	})

	t.Run("same-depth exclusion hands matches to remote", func(t *testing.T) {
		extra := "exclude_paths = " + tomlStrings([]string{glob}) + "\n"
		cfg := writeCheckConfig(t, literalPathsConfig([]string{glob}, extra))
		res := Check(cfg)
		if len(res.Errors) != 0 {
			t.Fatalf("errors = %+v, want none", res.Errors)
		}
		for _, name := range []string{"dir1", "dir2"} {
			rec := checkRecord(t, res, filepath.Join(g, name), "matched")
			if rec.Source != "remote" || rec.Exists != nil {
				t.Fatalf("%s record = %+v, want remote exists=null", name, rec)
			}
		}
	})

	t.Run("duplicate declarations collapse", func(t *testing.T) {
		tree := filepath.Join(base, "tree")
		if err := os.Mkdir(tree, 0o755); err != nil {
			t.Fatal(err)
		}
		cfg := writeCheckConfig(t, literalPathsConfig([]string{tree, tree + "/", tree}, ""))
		res := Check(cfg)
		if len(res.Paths) != 1 {
			t.Fatalf("paths = %+v, want one deduplicated declaration", res.Paths)
		}
		checkRecord(t, res, tree, "declaration")
	})
}

func TestCheck__ReadOnlyResolverAndCacheTargets(t *testing.T) {
	base := t.TempDir()
	ro := filepath.Join(base, "ro")
	if err := os.Mkdir(ro, 0o755); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(base, "cache-dir")
	if err := os.Mkdir(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	missingRo := filepath.Join(base, "missing-ro")
	body := fmt.Sprintf("[local]\nlocalize_resolver = false\npaths = %s\nread_only_paths = %s\n[remote_cache]\ntargets = %s\nmetadata_targets = %s\nmax_bytes = 1024\nmax_age = \"1m\"\nmetadata_max_age = \"30s\"\n",
		tomlStrings([]string{ro, cacheDir}),
		tomlStrings([]string{ro, missingRo}),
		tomlStrings([]string{"/var/lib/rsbx-check-cache", cacheDir}),
		tomlStrings([]string{"/var/lib/rsbx-check-meta"}),
	)
	cfg := writeCheckConfig(t, body)
	res := Check(cfg)
	if len(res.Errors) != 0 {
		t.Fatalf("errors = %+v, want none", res.Errors)
	}
	rec := checkRecord(t, res, ro, "declaration")
	if rec.Source != "local" || !rec.ReadOnly || rec.Exists == nil || !*rec.Exists {
		t.Fatalf("read-only record = %+v, want local read_only=true exists=true", rec)
	}
	missing := checkRecord(t, res, missingRo, "declaration")
	if missing.Source != "local" || !missing.ReadOnly || missing.Exists == nil || *missing.Exists {
		t.Fatalf("missing read-only record = %+v, want local read_only=true exists=false", missing)
	}
	cache := checkRecord(t, res, cacheDir, "declaration")
	if cache.Source != "local" || cache.Exists == nil || !*cache.Exists {
		t.Fatalf("cache target record = %+v, want local exists=true", cache)
	}
	remoteCache := checkRecord(t, res, "/var/lib/rsbx-check-cache", "declaration")
	if remoteCache.Source != "remote" || remoteCache.Exists != nil {
		t.Fatalf("remote cache record = %+v, want remote exists=null", remoteCache)
	}
	remoteMeta := checkRecord(t, res, "/var/lib/rsbx-check-meta", "declaration")
	if remoteMeta.Source != "remote" || remoteMeta.Exists != nil {
		t.Fatalf("remote metadata record = %+v, want remote exists=null", remoteMeta)
	}
}

func TestCheck__ResolverPathsFollowLinkChain(t *testing.T) {
	cfg := writeCheckConfig(t, "[local]\nlocalize_resolver = true\npaths = []\n")
	res := Check(cfg)
	if len(res.Errors) != 0 {
		t.Fatalf("errors = %+v, want none", res.Errors)
	}
	for _, rp := range []string{"/etc/hosts", "/etc/resolv.conf"} {
		rec := checkRecord(t, res, rp, "declaration")
		if rec.Source != "local" || !rec.ReadOnly || rec.Exists == nil || !*rec.Exists {
			t.Fatalf("%s record = %+v, want local read_only=true exists=true", rp, rec)
		}
	}
	excluded := writeCheckConfig(t, "[local]\nlocalize_resolver = true\npaths = []\nexclude_paths = [\"/etc/hosts\"]\n")
	res = Check(excluded)
	rec := checkRecord(t, res, "/etc/hosts", "declaration")
	if rec.Source != "remote" || rec.ReadOnly || rec.Exists != nil {
		t.Fatalf("excluded resolver record = %+v, want remote read_only=false exists=null", rec)
	}
}

func TestCheck__ConfigErrors(t *testing.T) {
	t.Run("missing config", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "absent.toml")
		res := Check(missing)
		if len(res.Paths) != 0 {
			t.Fatalf("paths = %+v, want none", res.Paths)
		}
		checkError(t, res, "config", "", "config_missing")
	})
	t.Run("syntax error", func(t *testing.T) {
		cfg := writeCheckConfig(t, "[local]\npaths = [\n")
		res := Check(cfg)
		checkError(t, res, "config", "", "syntax")
	})
	t.Run("unknown key", func(t *testing.T) {
		cfg := writeCheckConfig(t, "[local]\nunknown_setting = 1\n")
		res := Check(cfg)
		checkError(t, res, "config", "", "syntax")
	})
	t.Run("relative local path", func(t *testing.T) {
		cfg := writeCheckConfig(t, "[local]\npaths = [\"relative/tree\"]\n")
		res := Check(cfg)
		checkError(t, res, "local.paths", "", "syntax")
	})
	t.Run("reserved literal path", func(t *testing.T) {
		cfg := writeCheckConfig(t, literalPathsConfig([]string{"/proc/rsbx-check"}, ""))
		res := Check(cfg)
		checkError(t, res, "local.paths", "/proc/rsbx-check", "reserved_path")
	})
	t.Run("reserved glob pattern", func(t *testing.T) {
		cfg := writeCheckConfig(t, literalPathsConfig([]string{"/proc/*"}, ""))
		res := Check(cfg)
		checkError(t, res, "local.paths", "/proc/*", "reserved_path")
	})
}
