// Package config loads the sandbox definition.
//
// Format: a deliberately small TOML subset (tables, string/bool/integer/array
// values, comments). Parsing it directly keeps the binary dependency free.
package config

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	// Daemon is where non-whitelisted commands execute.
	Daemon Daemon `json:"daemon"`
	// Local lists executables that run on this machine.
	Local Local `json:"local"`
	// Sandbox controls the local view.
	Sandbox Sandbox `json:"sandbox"`
	// RemoteCache configures the optional per-session remote content and
	// metadata cache. An empty targets list keeps each kind off.
	RemoteCache RemoteCache `json:"remote_cache"`
	// RemoteWriteBatch configures opt-in same-session write batching (C-31).
	// An empty Targets list keeps it off.
	RemoteWriteBatch RemoteWriteBatch `json:"remote_write_batch"`
}

// RemoteWriteBatch is the C-31 opt-in write batching configuration. Targets
// are absolute directory prefixes; a write is admitted only when the path it
// was opened through and the file's actual location are both below one.
type RemoteWriteBatch struct {
	Targets []string `json:"targets"`
}

// Validate rejects malformed write batching targets before a session starts.
func (c RemoteWriteBatch) Validate() error {
	for i, raw := range c.Targets {
		target := strings.TrimSpace(raw)
		if target == "" {
			return fmt.Errorf("remote_write_batch.targets[%d] must not be empty", i)
		}
		if !strings.HasPrefix(target, "/") {
			return fmt.Errorf("remote_write_batch.targets[%d] %q is not absolute", i, raw)
		}
		if target == "/" {
			return fmt.Errorf("remote_write_batch.targets[%d] %q must not be the root directory", i, raw)
		}
		if strings.HasSuffix(target, "/") {
			return fmt.Errorf("remote_write_batch.targets[%d] %q must not have an empty segment", i, raw)
		}
		if strings.ContainsAny(target, "*?[") {
			return fmt.Errorf("remote_write_batch.targets[%d] %q must not be a glob pattern", i, raw)
		}
		for j, seg := range strings.Split(target, "/") {
			if j == 0 && seg == "" {
				continue // the leading separator of an absolute path
			}
			if seg == "" || seg == "." || seg == ".." {
				return fmt.Errorf("remote_write_batch.targets[%d] %q has forbidden segment %q", i, raw, seg)
			}
		}
	}
	return nil
}

// RemoteCache is the explicit remote cache configuration (C-30): content
// targets with MaxAge and metadata targets with MetadataMaxAge share one byte
// budget. Targets are absolute remote paths or segment-matched glob patterns.
// Each TTL is required when its own targets are set and has no default.
type RemoteCache struct {
	Targets         []string      `json:"targets"`
	MetadataTargets []string      `json:"metadata_targets"`
	MaxBytes        int64         `json:"max_bytes"`
	MaxAge          time.Duration `json:"max_age"`
	MetadataMaxAge  time.Duration `json:"metadata_max_age"`
}

// Validate rejects malformed cache settings before a session can start.
func (c RemoteCache) Validate() error {
	if c.MaxBytes < 0 {
		return fmt.Errorf("remote_cache.max_bytes must not be negative: %d", c.MaxBytes)
	}
	if c.MaxAge < 0 || (c.MaxAge > 0 && c.MaxAge <= time.Second) {
		return fmt.Errorf("remote_cache.max_age must be a finite duration greater than 1s: %s", c.MaxAge)
	}
	if c.MetadataMaxAge < 0 || (c.MetadataMaxAge > 0 && c.MetadataMaxAge <= time.Second) {
		return fmt.Errorf("remote_cache.metadata_max_age must be a finite duration greater than 1s: %s", c.MetadataMaxAge)
	}
	targets, err := validateCacheTargets("remote_cache.targets", c.Targets)
	if err != nil {
		return err
	}
	metaTargets, err := validateCacheTargets("remote_cache.metadata_targets", c.MetadataTargets)
	if err != nil {
		return err
	}
	if targets == 0 && c.MaxAge != 0 {
		return fmt.Errorf("remote_cache.max_age is set without remote_cache.targets")
	}
	if metaTargets == 0 && c.MetadataMaxAge != 0 {
		return fmt.Errorf("remote_cache.metadata_max_age is set without remote_cache.metadata_targets")
	}
	if targets == 0 && metaTargets == 0 {
		return nil
	}
	if c.MaxBytes <= 0 {
		return fmt.Errorf("remote_cache.max_bytes must be positive when targets are configured")
	}
	if targets > 0 && c.MaxAge <= time.Second {
		return fmt.Errorf("remote_cache.max_age is required and must be greater than 1s when targets are configured")
	}
	if metaTargets > 0 && c.MetadataMaxAge <= time.Second {
		return fmt.Errorf("remote_cache.metadata_max_age is required and must be greater than 1s when metadata targets are configured")
	}
	return nil
}

func validateCacheTargets(field string, targets []string) (int, error) {
	count := 0
	for i, raw := range targets {
		target := strings.TrimSpace(raw)
		if target == "" {
			continue
		}
		count++
		if !strings.HasPrefix(target, "/") {
			return 0, fmt.Errorf("%s[%d] %q is not absolute", field, i, raw)
		}
		for _, seg := range strings.Split(target, "/") {
			if seg == ".." {
				return 0, fmt.Errorf("%s[%d] %q must not contain ..", field, i, raw)
			}
		}
		if strings.ContainsAny(target, "*?[") {
			if _, err := path.Match(target, ""); err != nil {
				return 0, fmt.Errorf("%s[%d] %q is not a valid pattern: %w", field, i, raw, err)
			}
		}
	}
	return count, nil
}

type Daemon struct {
	// Transport is "unix" (socket) or "ssh" (spawn Command).
	Transport     string `json:"transport"`
	Socket        string `json:"socket"`
	Command       string `json:"command"`
	Address       string `json:"address"`
	TLSCA         string `json:"tls_ca"`
	TLSCert       string `json:"tls_cert"`
	TLSKey        string `json:"tls_key"`
	ServerName    string `json:"server_name"`
	Reverse       bool   `json:"reverse"`
	TLSSkipVerify bool   `json:"tls_skip_verify"`
}

// EffectiveEndpoint names the daemon for error messages.
func (d Daemon) EffectiveEndpoint() string {
	if d.Transport == "tls" {
		return d.Address
	}
	if d.Transport == "ssh" {
		return d.Command
	}
	return d.Socket
}

type Local struct {
	// Allow is the list of executables permitted to run on this machine.
	// A directory prefix, a glob or a single file.
	Allow []string `json:"allow"`
	// Paths are trees served straight from this machine instead of the
	// daemon: they are local content. Matched paths are read and written
	// locally, with no round trip.
	Paths []string `json:"paths"`
	// ReadOnlyPaths are served locally but cannot be modified. Toolchain
	// directories belong here; anything holding user state does not.
	ReadOnlyPaths []string `json:"read_only_paths"`
	// ExcludePaths are answered by the daemon even when a local tree covers
	// them. They carve names out of Paths and ReadOnlyPaths without changing
	// what the local trees declare for validation.
	ExcludePaths []string `json:"exclude_paths"`
	// LocalizeResolver makes /etc/hosts and /etc/resolv.conf implicit local
	// read-only paths. It defaults to true so a container's resolver files win
	// over the daemon host's; false restores the old source rules.
	LocalizeResolver bool `json:"localize_resolver"`
	// Entry is the shell started inside the sandbox.
	Entry string `json:"entry"`
}

type Sandbox struct {
	// Mount is where the sandbox view appears on this machine.
	Mount string `json:"mount"`
	// Cache is disposable runtime scratch the client and its helpers use to
	// stage transient data. It is not a snapshot of remote files: no file is
	// ever served from a stale copy of the daemon's tree, so deleting it
	// only costs the client re-staging what it needs.
	Cache string `json:"cache"`
	// UnshareUser creates a user namespace for the sandbox. Outside a
	// container that is what allows it to run unprivileged. Inside one the
	// runtime has already done it, and nested creation is refused on some
	// hosts (GitHub Actions refuses the uid map outright), so it is skipped.
	UnshareUser bool `json:"unshare_user"`
}

// Default returns a working configuration for a first run.
func Default() *Config {
	home, _ := os.UserHomeDir()
	return &Config{
		Daemon: Daemon{Transport: "unix", Socket: filepath.Join(home, ".rsbx", "daemon.sock")},
		Local: Local{
			// Nothing on this machine is allowlisted by default. The entry
			// shell runs here implicitly and every other command runs on the
			// daemon; no host /usr/bin tree or library directory is pulled
			// in implicitly.
			Allow:            []string{},
			LocalizeResolver: true,
			Entry:            "/bin/sh",
		},
		Sandbox: Sandbox{
			Mount:       filepath.Join(home, ".rsbx", "sandbox"),
			Cache:       filepath.Join(home, ".rsbx", "cache"),
			UnshareUser: true,
		},
	}
}

// Load reads path; a missing file yields Default().
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Default(), nil
		}
		return nil, err
	}
	return Parse(string(data))
}

// Parse understands the subset described in parseValue.
func Parse(src string) (*Config, error) {
	cfg := Default()
	cfg.Local.Allow = []string{}
	table := ""
	lines := strings.Split(src, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if !strings.HasSuffix(line, "]") {
				return nil, fmt.Errorf("line %d: unterminated table", i+1)
			}
			table = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("line %d: expected key = value", i+1)
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])

		// An array may span lines; keep consuming until the brackets balance,
		// counting only brackets that are outside a quoted string.
		if strings.HasPrefix(val, "[") && !balanced(val) {
			start := i + 1
			for i+1 < len(lines) {
				i++
				val += "\n" + strings.TrimSpace(stripComment(lines[i]))
				if balanced(val) {
					break
				}
			}
			if !balanced(val) {
				return nil, fmt.Errorf("line %d: unterminated array", start)
			}
		}
		if err := assign(cfg, table, key, val); err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
	}
	expandHome(cfg)
	if err := cfg.RemoteCache.Validate(); err != nil {
		return nil, err
	}
	if err := cfg.RemoteWriteBatch.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func expandHome(cfg *Config) {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	fix := func(s string) string {
		if s == "~" {
			return home
		}
		if strings.HasPrefix(s, "~/") {
			return filepath.Join(home, s[2:])
		}
		return s
	}
	cfg.Daemon.Socket = fix(cfg.Daemon.Socket)
	cfg.Daemon.TLSCA = fix(cfg.Daemon.TLSCA)
	cfg.Daemon.TLSCert = fix(cfg.Daemon.TLSCert)
	cfg.Daemon.TLSKey = fix(cfg.Daemon.TLSKey)
	cfg.Sandbox.Mount = fix(cfg.Sandbox.Mount)
	cfg.Sandbox.Cache = fix(cfg.Sandbox.Cache)
	for i := range cfg.Local.Paths {
		cfg.Local.Paths[i] = fix(cfg.Local.Paths[i])
	}
	for i := range cfg.Local.ReadOnlyPaths {
		cfg.Local.ReadOnlyPaths[i] = fix(cfg.Local.ReadOnlyPaths[i])
	}
	for i := range cfg.Local.ExcludePaths {
		cfg.Local.ExcludePaths[i] = fix(cfg.Local.ExcludePaths[i])
	}
}

func assign(cfg *Config, table, key, raw string) error {
	str := func(dst *string) error {
		v, err := parseString(raw)
		if err != nil {
			return err
		}
		*dst = v
		return nil
	}
	list := func(dst *[]string) error {
		v, err := parseArray(raw)
		if err != nil {
			return err
		}
		*dst = v
		return nil
	}
	switch table {
	case "daemon":
		switch key {
		case "transport":
			return str(&cfg.Daemon.Transport)
		case "socket":
			return str(&cfg.Daemon.Socket)
		case "command":
			return str(&cfg.Daemon.Command)
		case "address":
			return str(&cfg.Daemon.Address)
		case "tls_ca":
			return str(&cfg.Daemon.TLSCA)
		case "tls_cert":
			return str(&cfg.Daemon.TLSCert)
		case "tls_key":
			return str(&cfg.Daemon.TLSKey)
		case "server_name":
			return str(&cfg.Daemon.ServerName)
		case "reverse":
			value, err := parseBool(raw)
			cfg.Daemon.Reverse = value
			return err
		case "tls_skip_verify":
			value, err := parseBool(raw)
			cfg.Daemon.TLSSkipVerify = value
			return err
		}
	case "local":
		switch key {
		case "allow":
			return list(&cfg.Local.Allow)
		case "paths":
			return list(&cfg.Local.Paths)
		case "read_only_paths":
			return list(&cfg.Local.ReadOnlyPaths)
		case "exclude_paths":
			return list(&cfg.Local.ExcludePaths)
		case "localize_resolver":
			value, err := parseBool(raw)
			if err != nil {
				return fmt.Errorf("local.localize_resolver %q: %w", strings.TrimSpace(raw), err)
			}
			cfg.Local.LocalizeResolver = value
			return nil
		case "entry":
			return str(&cfg.Local.Entry)
		}
	case "remote":
		// Removed: rsbxd runs on its own host, so the tree it serves is that
		// machine's native filesystem. Accepting a root here silently did
		// nothing.
		return fmt.Errorf("the [remote] table was removed: rsbxd serves its own filesystem, so paths are native paths on that machine")

	case "sandbox_old_share":
		return fmt.Errorf("unreachable")
	case "sandbox":
		switch key {
		case "mount":
			return str(&cfg.Sandbox.Mount)
		case "cache":
			return str(&cfg.Sandbox.Cache)
		case "unshare_user":
			v, err := parseBool(raw)
			if err != nil {
				return err
			}
			cfg.Sandbox.UnshareUser = v
			return nil

		case "remote", "root":
			return fmt.Errorf("the daemon's filesystem is not a client setting: rsbxd serves its own filesystem, so paths are native paths on that machine")
		}
	case "remote_cache":
		switch key {
		case "targets":
			return list(&cfg.RemoteCache.Targets)
		case "metadata_targets":
			return list(&cfg.RemoteCache.MetadataTargets)
		case "max_bytes":
			v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
			if err != nil {
				return fmt.Errorf("remote_cache.max_bytes: expected an integer number of bytes")
			}
			if v < 0 {
				return fmt.Errorf("remote_cache.max_bytes must not be negative: %d", v)
			}
			cfg.RemoteCache.MaxBytes = v
			return nil
		case "max_age":
			s, err := parseString(raw)
			if err != nil {
				return err
			}
			d, err := time.ParseDuration(s)
			if err != nil {
				return fmt.Errorf("remote_cache.max_age: %w", err)
			}
			if d <= time.Second {
				return fmt.Errorf("remote_cache.max_age must be a finite duration greater than 1s: %q", s)
			}
			cfg.RemoteCache.MaxAge = d
			return nil
		case "metadata_max_age":
			s, err := parseString(raw)
			if err != nil {
				return err
			}
			d, err := time.ParseDuration(s)
			if err != nil {
				return fmt.Errorf("remote_cache.metadata_max_age: %w", err)
			}
			if d <= time.Second {
				return fmt.Errorf("remote_cache.metadata_max_age must be a finite duration greater than 1s: %q", s)
			}
			cfg.RemoteCache.MetadataMaxAge = d
			return nil
		}
	case "remote_write_batch":
		switch key {
		case "targets":
			if err := list(&cfg.RemoteWriteBatch.Targets); err != nil {
				return fmt.Errorf("remote_write_batch.targets: %w", err)
			}
			return nil
		}
	case "":
		return fmt.Errorf("key %q outside a table", key)
	}
	if table == "sandbox" && key == "share" {
		return fmt.Errorf("sandbox.share was renamed to sandbox.cache: it is disposable runtime scratch, not a shared tree")
	}
	return fmt.Errorf("unknown key %s.%s", table, key)
}

// balanced reports whether every '[' in s is matched by a ']', ignoring
// brackets inside double quotes.
func balanced(s string) bool {
	depth, inQuote, escaped := 0, false, false
	for _, r := range s {
		switch {
		case escaped:
			escaped = false
		case r == '\\' && inQuote:
			escaped = true
		case r == '"':
			inQuote = !inQuote
		case inQuote:
		case r == '[':
			depth++
		case r == ']':
			depth--
		}
	}
	return depth == 0 && !inQuote
}

// stripComment removes a trailing # comment that is outside a quoted string.
func stripComment(s string) string {
	inQuote, escaped := false, false
	for i, r := range s {
		switch {
		case escaped:
			escaped = false
		case r == '\\' && inQuote:
			escaped = true
		case r == '"':
			inQuote = !inQuote
		case r == '#' && !inQuote:
			return s[:i]
		}
	}
	return s
}

func parseBool(raw string) (bool, error) {
	switch strings.TrimSpace(raw) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("expected true or false")
}

func parseString(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "\"") || !strings.HasSuffix(raw, "\"") || len(raw) < 2 {
		return "", fmt.Errorf("expected a quoted string")
	}
	s, err := strconv.Unquote(raw)
	if err != nil {
		return "", err
	}
	return s, nil
}

func parseArray(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "[") || !strings.HasSuffix(raw, "]") {
		return nil, fmt.Errorf("expected [ ... ]")
	}
	inner := strings.TrimSpace(raw[1 : len(raw)-1])
	if inner == "" {
		return nil, nil
	}
	var out []string
	for _, part := range splitTop(inner) {
		s, err := parseString(strings.TrimSpace(part))
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// splitTop splits on commas that are outside quotes.
func splitTop(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote, escaped := false, false
	for _, r := range s {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case r == '\\' && inQuote:
			cur.WriteRune(r)
			escaped = true
		case r == '"':
			inQuote = !inQuote
			cur.WriteRune(r)
		case r == ',' && !inQuote:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	if strings.TrimSpace(cur.String()) != "" {
		out = append(out, cur.String())
	}
	return out
}
