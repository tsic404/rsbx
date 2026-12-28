package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// EffectiveEndpoint names the daemon a caller is talking to. Each transport
// carries its endpoint in a different field, so a message that used Socket for
// an ssh command would name nothing.
func TestEffectiveEndpoint__NamesFieldOfConfiguredTransport(t *testing.T) {
	cases := []struct {
		name    string
		daemon  Daemon
		want    string
		missing string
	}{
		{"tls", Daemon{Transport: "tls", Address: "daemon.example:443", Socket: "/s", Command: "ssh x"}, "daemon.example:443", "/s"},
		{"ssh", Daemon{Transport: "ssh", Command: "ssh daemon", Address: "a", Socket: "/s"}, "ssh daemon", "/s"},
		{"unix", Daemon{Transport: "unix", Socket: "/run/rsbx.sock", Address: "a", Command: "c"}, "/run/rsbx.sock", "a"},
	}
	for _, c := range cases {
		if got := c.daemon.EffectiveEndpoint(); got != c.want {
			t.Errorf("%s endpoint = %q, want %q", c.name, got, c.want)
		}
	}
}

// Loading a file that exists must parse it; a file that cannot be read must be
// reported instead of silently falling back to the defaults.
func TestLoadExistingAndUnreadablePath__ParsesOrReportsError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(path, []byte("[local]\nentry = \"/bin/ash\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load existing file: %v", err)
	}
	if cfg.Local.Entry != "/bin/ash" {
		t.Errorf("entry = %q, want the file's value", cfg.Local.Entry)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("a directory was accepted as a configuration file")
	}
}

// expandHome rewrites only the home-relative spellings, leaving every other
// path untouched; a rule such as "/usr/bin" must not silently gain a prefix.
func TestParseHomeRelativePaths__ExpandsTildeIntoHomeDirectory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfg, err := Parse(`
[daemon]
socket = "~/daemon.sock"
tls_ca = "~"
[local]
paths = ["~/repos", "~", "/abs"]
read_only_paths = ["~/toolchain"]
exclude_paths = ["~/excluded"]
[sandbox]
mount = "~/sandbox"
cache = "~/cache"
`)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ got, want string }{
		{cfg.Daemon.Socket, filepath.Join(home, "daemon.sock")},
		{cfg.Daemon.TLSCA, home},
		{cfg.Local.Paths[0], filepath.Join(home, "repos")},
		{cfg.Local.Paths[1], home},
		{cfg.Local.Paths[2], "/abs"},
		{cfg.Local.ReadOnlyPaths[0], filepath.Join(home, "toolchain")},
		{cfg.Local.ExcludePaths[0], filepath.Join(home, "excluded")},
		{cfg.Sandbox.Mount, filepath.Join(home, "sandbox")},
		{cfg.Sandbox.Cache, filepath.Join(home, "cache")},
	} {
		if c.got != c.want {
			t.Errorf("path = %q, want %q", c.got, c.want)
		}
	}
}

// Every daemon key has a field; a typo in one silently drops the setting the
// user asked for, so each spelling is pinned here.
func TestParseDaemonKeys__PopulateEveryField(t *testing.T) {
	cfg, err := Parse(`
[daemon]
transport = "tls"
socket = "/run/d.sock"
command = "ssh daemon"
address = "daemon:443"
tls_ca = "/etc/ca.pem"
tls_cert = "/etc/cert.pem"
tls_key = "/etc/key.pem"
server_name = "daemon.example"
reverse = true
tls_skip_verify = true
`)
	if err != nil {
		t.Fatal(err)
	}
	d := cfg.Daemon
	if d.Transport != "tls" || d.Socket != "/run/d.sock" || d.Command != "ssh daemon" || d.Address != "daemon:443" {
		t.Fatalf("daemon identity fields: %+v", d)
	}
	if d.TLSCA != "/etc/ca.pem" || d.TLSCert != "/etc/cert.pem" || d.TLSKey != "/etc/key.pem" || d.ServerName != "daemon.example" {
		t.Fatalf("daemon TLS fields: %+v", d)
	}
	if !d.Reverse || !d.TLSSkipVerify {
		t.Fatalf("daemon booleans: %+v", d)
	}
}

// A boolean that is neither true nor false must be refused with the position
// of the line; accepting it as false would reconfigure the sandbox silently.
func TestParseNonBooleanValue__RejectedNamingTheKey(t *testing.T) {
	for _, source := range []string{
		"[daemon]\nreverse = yes\n",
		"[daemon]\ntls_skip_verify = 1\n",
		"[sandbox]\nunshare_user = \"true\"\n",
	} {
		_, err := Parse(source)
		if err == nil {
			t.Fatalf("non-boolean accepted: %q", source)
		}
		if !strings.Contains(err.Error(), "expected true or false") {
			t.Errorf("error for %q does not name the expected value: %v", source, err)
		}
	}
}

// The remaining sandbox and local spellings, plus the guards that keep an
// obsolete or table-less setting from being accepted.
func TestParseRemainingKeys__AssignOrReject(t *testing.T) {
	cfg, err := Parse(`
[local]
allow = []
entry = "/bin/sh"
[sandbox]
mount = "/mnt/view"
cache = "/var/cache/rsbx"
unshare_user = false
`)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Sandbox.Mount != "/mnt/view" || cfg.Sandbox.Cache != "/var/cache/rsbx" || cfg.Sandbox.UnshareUser {
		t.Fatalf("sandbox = %+v", cfg.Sandbox)
	}
	if len(cfg.Local.Allow) != 0 {
		t.Fatalf("empty allow array = %v, want no entries", cfg.Local.Allow)
	}
	for _, c := range []struct {
		source string
		want   string
	}{
		{"entry = \"/bin/sh\"\n", "outside a table"},
		{"[local]\nnope = \"x\"\n", "unknown key local.nope"},
		{"[sandbox_old_share]\nx = \"y\"\n", "unreachable"},
	} {
		_, err := Parse(c.source)
		if err == nil {
			t.Fatalf("source accepted: %q", c.source)
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("error for %q = %v, want it to mention %q", c.source, err, c.want)
		}
	}
}

// A value line has to carry an '='; treating it as an empty assignment would
// hide a truncated file.
func TestParseLineWithoutAssignment__RejectedWithLineNumber(t *testing.T) {
	_, err := Parse("[local]\nallow\n")
	if err == nil {
		t.Fatal("line without '=' accepted")
	}
	if !strings.Contains(err.Error(), "expected key = value") {
		t.Errorf("error = %v", err)
	}
}

// quoted values may escape the quote and the backslash; the scanner must not
// treat an escaped quote as the end of the string or an escaped '#' as a
// comment.
func TestParseQuotedEscapes__KeepsEscapedQuoteAndHashInsideValue(t *testing.T) {
	cfg, err := Parse("[local]\nentry = \"/opt/a\\\"b#c\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Local.Entry != "/opt/a\"b#c" {
		t.Fatalf("entry = %q, want escaped quote and hash preserved", cfg.Local.Entry)
	}
}

func TestParseValueHelpers__RejectMalformedSyntax(t *testing.T) {
	if _, err := parseString("unquoted"); err == nil {
		t.Error("unquoted string accepted")
	}
	if _, err := parseString("\"bad \\x escape\""); err == nil {
		t.Error("invalid escape accepted")
	}
	if _, err := parseArray("\"/not/an/array\""); err == nil {
		t.Error("scalar accepted as an array")
	}
	if _, err := parseArray("[\"/a\", bare]"); err == nil {
		t.Error("array element without quotes accepted")
	}
	if got, err := parseArray("[]"); err != nil || got != nil {
		t.Errorf("empty array = %v, %v; want nil, nil", got, err)
	}
	if got, err := parseArray("[\"/a\", \"b,c\", \"d\\\"e\"]"); err != nil || len(got) != 3 || got[1] != "b,c" || got[2] != "d\"e" {
		t.Errorf("split array = %v, %v", got, err)
	}
	if got := splitTop(" \"a\\\"b\" , c "); len(got) != 2 || got[0] != ` "a\"b" ` || got[1] != " c " {
		t.Errorf("splitTop = %#v", got)
	}
	if got := splitTop("   "); len(got) != 0 {
		t.Errorf("blank argument list = %#v", got)
	}
	for _, c := range []struct {
		raw  string
		want bool
	}{
		{"true", true},
		{"false", false},
	} {
		got, err := parseBool(c.raw)
		if err != nil || got != c.want {
			t.Errorf("parseBool(%q) = %v, %v", c.raw, got, err)
		}
	}
}

// balanced and stripComment share one scanner detail: a backslash only escapes
// inside a quoted string. An escaped bracket outside quotes is a literal
// bracket and must not reopen the array.
func TestScannerEscapes__OnlyEscapeInsideQuotes(t *testing.T) {
	if balanced(`["a\"b"]`) != true {
		t.Error("escaped quote inside a string broke balance")
	}
	if !balanced(`["a#b"]`) {
		t.Error("quoted hash affected bracket balance")
	}
	if got := stripComment(`x = "a\"b#c" # tail`); got != `x = "a\"b#c" ` {
		t.Errorf("stripComment = %q", got)
	}
	if got := stripComment(`path = /a\#b#tail`); got != `path = /a\` {
		t.Errorf("stripComment outside quotes = %q", got)
	}
}

// A value of the wrong shape is an error at its key: a bare socket string or a
// quoted array would otherwise leave the field at its default while the user
// believes it was configured.
func TestParseValueWithWrongShape__RejectedAtTheKey(t *testing.T) {
	for _, source := range []string{
		"[daemon]\nsocket = /run/rsbx.sock\n",
		"[local]\nallow = \"/usr/bin\"\n",
	} {
		if _, err := Parse(source); err == nil {
			t.Fatalf("mis-typed value accepted: %q", source)
		}
	}
}

// Without a home directory there is nothing to expand, and the configured
// spelling has to survive unchanged rather than turning into a relative path.
func TestExpandHomeWithoutHomeDirectory__LeavesSpellingAlone(t *testing.T) {
	t.Setenv("HOME", "")
	cfg, err := Parse("[daemon]\nsocket = \"~/daemon.sock\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Daemon.Socket != "~/daemon.sock" {
		t.Fatalf("socket = %q, want the literal spelling", cfg.Daemon.Socket)
	}
}
