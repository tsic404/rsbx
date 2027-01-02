//go:build linux

package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrepare__LiteralLocalRootsRejectNonDirectories(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "dir")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(base, "dangling")
	if err := os.Symlink(filepath.Join(base, "absent"), dangling); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(base, "missing")

	t.Run("existing directory and missing path allocate", func(t *testing.T) {
		exe, cfg := covAPrepareFixture(t)
		cfg.Local.Paths = []string{dir, missing}
		if _, err := Prepare(cfg, exe); err != nil {
			t.Fatalf("Prepare: %v", err)
		}
	})
	t.Run("excluded non-directory allocates as remote", func(t *testing.T) {
		exe, cfg := covAPrepareFixture(t)
		cfg.Local.Paths = []string{file}
		cfg.Local.ExcludePaths = []string{file}
		if _, err := Prepare(cfg, exe); err != nil {
			t.Fatalf("Prepare: %v", err)
		}
	})
	for _, tc := range []struct {
		name     string
		path     string
		field    string
		readOnly bool
	}{
		{"regular file", file, "local.paths", false},
		{"symlink to directory", link, "local.paths", false},
		{"dangling symlink", dangling, "local.paths", false},
		{"read-only regular file", file, "local.read_only_paths", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exe, cfg := covAPrepareFixture(t)
			if tc.readOnly {
				cfg.Local.ReadOnlyPaths = []string{tc.path}
			} else {
				cfg.Local.Paths = []string{tc.path}
			}
			_, err := Prepare(cfg, exe)
			if err == nil {
				t.Fatal("Prepare accepted a non-directory literal root")
			}
			if !strings.Contains(err.Error(), tc.field) || !strings.Contains(err.Error(), tc.path) {
				t.Fatalf("Prepare error = %q, want %s and %s", err, tc.field, tc.path)
			}
		})
	}
}
