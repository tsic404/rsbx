package config

import (
	"strconv"
	"strings"
	"testing"
)

const sample = `
# comment line
[daemon]
transport = "unix"
socket    = "/tmp/rsbx.sock"

[local]
allow = ["/usr/bin", "/bin", "/opt/my tools/bin"]
paths = ["/work", "/home/u/repos"]
read_only_paths = ["/usr"]
exclude_paths = ["/work/secrets", "/tasks/*/home/skills"]
entry = "/usr/bin/bash"

[sandbox]
mount = "/home/u/.rsbx/sandbox"
`

func TestParseSampleConfig__PopulatesDaemonAndLocalFields(t *testing.T) {
	cfg, err := Parse(sample)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Daemon.Transport != "unix" || cfg.Daemon.Socket != "/tmp/rsbx.sock" {
		t.Fatalf("daemon: %+v", cfg.Daemon)
	}
	if cfg.Local.Entry != "/usr/bin/bash" {
		t.Errorf("entry = %q", cfg.Local.Entry)
	}
	wantAllow := []string{"/usr/bin", "/bin", "/opt/my tools/bin"}
	if strings.Join(cfg.Local.Allow, "|") != strings.Join(wantAllow, "|") {
		t.Errorf("allow = %v, want %v", cfg.Local.Allow, wantAllow)
	}
	if len(cfg.Local.Paths) != 2 || len(cfg.Local.ReadOnlyPaths) != 1 {
		t.Errorf("paths = %v read-only = %v", cfg.Local.Paths, cfg.Local.ReadOnlyPaths)
	}
	wantExclude := []string{"/work/secrets", "/tasks/*/home/skills"}
	if strings.Join(cfg.Local.ExcludePaths, "|") != strings.Join(wantExclude, "|") {
		t.Errorf("exclude_paths = %v, want %v", cfg.Local.ExcludePaths, wantExclude)
	}
}

func TestParseUnknownKey__ReturnsError(t *testing.T) {
	if _, err := Parse("[local]\nnope = \"x\"\n"); err == nil {
		t.Fatal("unknown key accepted")
	}
}

func TestLocalizeResolver__DefaultsTrueAndAcceptsBoolean(t *testing.T) {
	cfg, err := Parse("[local]\nentry = \"/bin/sh\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Local.LocalizeResolver {
		t.Fatal("localize_resolver is false when omitted")
	}
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"true", true},
		{"false", false},
	} {
		cfg, err := Parse("[local]\nlocalize_resolver = " + tc.raw + "\n")
		if err != nil {
			t.Fatalf("%s: %v", tc.raw, err)
		}
		if cfg.Local.LocalizeResolver != tc.want {
			t.Errorf("localize_resolver = %v, want %v", cfg.Local.LocalizeResolver, tc.want)
		}
	}
}

func TestLocalizeResolver__RejectsNonBooleanNamingFieldAndValue(t *testing.T) {
	for _, raw := range []string{"\"no\"", "1", "yes"} {
		_, err := Parse("[local]\nlocalize_resolver = " + raw + "\n")
		if err == nil {
			t.Fatalf("%s accepted", raw)
		}
		for _, want := range []string{"line 2", "local.localize_resolver", strconv.Quote(strings.TrimSpace(raw)), "expected true or false"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s error %q does not contain %q", raw, err, want)
			}
		}
	}
}

func TestParseUnterminatedTableHeader__ReturnsError(t *testing.T) {
	if _, err := Parse("[local\nallow = []\n"); err == nil {
		t.Fatal("unterminated table accepted")
	}
}

func TestLoadMissingFile__AppliesDefaults(t *testing.T) {
	cfg, err := Load("/nonexistent/rsbx/config.toml")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Daemon.Transport == "" {
		t.Fatal("defaults not applied")
	}
	if len(cfg.Local.Allow) != 0 || cfg.Local.Entry != "/bin/sh" {
		t.Errorf("default local: allow=%v entry=%q", cfg.Local.Allow, cfg.Local.Entry)
	}
	if len(cfg.Local.ReadOnlyPaths) != 0 {
		t.Errorf("default read_only_paths = %v, want empty", cfg.Local.ReadOnlyPaths)
	}
	if len(cfg.Local.ExcludePaths) != 0 {
		t.Errorf("default exclude_paths = %v, want empty", cfg.Local.ExcludePaths)
	}
}

// The shipped example uses multi-line arrays, because a long allowlist is
// unreadable on one line. The parser has to accept that form.
func TestParseMultiLineArray__CollectsElementsAndSkipsComments(t *testing.T) {
	src := `
[local]
allow = [
  "/usr/bin/bash",   # a comment after an element
  "/usr/bin/env",
]
paths = [
  "/work",
]
`
	cfg, err := Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/usr/bin/bash", "/usr/bin/env"}
	if strings.Join(cfg.Local.Allow, ",") != strings.Join(want, ",") {
		t.Errorf("allow = %v, want %v", cfg.Local.Allow, want)
	}
	if len(cfg.Local.Paths) != 1 || cfg.Local.Paths[0] != "/work" {
		t.Errorf("paths = %v", cfg.Local.Paths)
	}
}

func TestParseUnterminatedArray__ReturnsError(t *testing.T) {
	if _, err := Parse("[local]\nallow = [\n  \"/a\",\n"); err == nil {
		t.Fatal("unterminated array accepted")
	}
}

func TestBalancedScan__IgnoresQuotedBracketsButRejectsUnclosed(t *testing.T) {
	if !balanced(`["[a]"]`) {
		t.Error("brackets inside a string counted")
	}
	if balanced(`["a"`) {
		t.Error("unclosed array seen as balanced")
	}
}

// Network namespaces are not a configurable capability, so a configuration
// that still carries the removed setting must fail like any other unknown key
// instead of being ignored.
func TestParseShareNetworkKey__RejectedAsUnknown(t *testing.T) {
	_, err := Parse("[sandbox]\nshare_network = true\n")
	if err == nil {
		t.Fatal("share_network accepted")
	}
	if !strings.Contains(err.Error(), "unknown key sandbox.share_network") {
		t.Errorf("error does not name the unknown setting: %v", err)
	}
}

func TestParseUnshareUserFalse__DisablesWhileDefaultStaysTrue(t *testing.T) {
	cfg, err := Parse("[sandbox]\nunshare_user = false\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Sandbox.UnshareUser {
		t.Fatal("unshare_user = false not applied")
	}
	d := Default()
	if !d.Sandbox.UnshareUser {
		t.Fatal("unshare_user must default to true")
	}
}

// The [remote] table used to be accepted and never read, so a user who set it
// saw no effect. It must now be a loud error rather than a silent no-op:
// rsbxd serves its own native filesystem, so there is nothing to configure.
func TestParseRemoteTable__RejectedWithNativeFilesystemMessage(t *testing.T) {
	_, err := Parse("[remote]\nroot = \"/srv/work\"\n")
	if err == nil {
		t.Fatal("[remote] accepted")
	}
	if !strings.Contains(err.Error(), "rsbxd serves its own filesystem") {
		t.Errorf("error does not say the daemon serves its own filesystem: %v", err)
	}
}

// sandbox.share was renamed to sandbox.cache; the old name must not silently
// configure something else.
func TestParseOldShareKey__RejectedNamingCache(t *testing.T) {
	_, err := Parse("[sandbox]\nshare = \"/tmp/x\"\n")
	if err == nil {
		t.Fatal("sandbox.share accepted")
	}
	if !strings.Contains(err.Error(), "cache") {
		t.Errorf("error does not mention the new name: %v", err)
	}
}

func TestParseSandboxRemoteKey__RejectedWithNativeFilesystemMessage(t *testing.T) {
	_, err := Parse("[sandbox]\nremote = \"/srv/work\"\n")
	if err == nil {
		t.Fatal("sandbox.remote accepted")
	}
	if !strings.Contains(err.Error(), "rsbxd serves its own filesystem") {
		t.Errorf("error does not say the daemon serves its own filesystem: %v", err)
	}
}
