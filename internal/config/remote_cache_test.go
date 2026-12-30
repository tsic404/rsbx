package config

import (
	"strings"
	"testing"
	"time"
)

func TestParseRemoteCache__PopulatesTargetsCapacityAndMaxAge(t *testing.T) {
	cfg, err := Parse(`
[remote_cache]
targets = ["/root/skills", "/tasks/*/home/skills"]
max_bytes = 1048576
max_age = "30s"
`)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.RemoteCache.Targets) != 2 || cfg.RemoteCache.Targets[1] != "/tasks/*/home/skills" {
		t.Fatalf("targets = %v", cfg.RemoteCache.Targets)
	}
	if cfg.RemoteCache.MaxBytes != 1048576 {
		t.Fatalf("max_bytes = %d", cfg.RemoteCache.MaxBytes)
	}
	if cfg.RemoteCache.MaxAge != 30*time.Second {
		t.Fatalf("max_age = %v", cfg.RemoteCache.MaxAge)
	}
}

func TestRemoteCacheDefault__StaysOff(t *testing.T) {
	cfg, err := Parse("")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.RemoteCache.Targets) != 0 {
		t.Fatalf("default targets = %v", cfg.RemoteCache.Targets)
	}
	if err := cfg.RemoteCache.Validate(); err != nil {
		t.Fatalf("default cache rejected: %v", err)
	}
}

func TestRemoteCacheValidation__RejectsInvalidSettings(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{"relative target", "[remote_cache]\ntargets = [\"root/skills\"]\nmax_bytes = 1\nmax_age = \"30s\"\n", "remote_cache.targets[0]"},
		{"parent traversal", "[remote_cache]\ntargets = [\"/root/../etc\"]\nmax_bytes = 1\nmax_age = \"30s\"\n", "remote_cache.targets[0]"},
		{"bad pattern", "[remote_cache]\ntargets = [\"/root/[bad\"]\nmax_bytes = 1\nmax_age = \"30s\"\n", "remote_cache.targets[0]"},
		{"missing max age", "[remote_cache]\ntargets = [\"/root/skills\"]\nmax_bytes = 1\n", "remote_cache.max_age"},
		{"max age one second", "[remote_cache]\ntargets = [\"/root/skills\"]\nmax_bytes = 1\nmax_age = \"1s\"\n", "remote_cache.max_age"},
		{"max age zero", "[remote_cache]\ntargets = [\"/root/skills\"]\nmax_bytes = 1\nmax_age = \"0s\"\n", "remote_cache.max_age"},
		{"max age unparsable", "[remote_cache]\ntargets = [\"/root/skills\"]\nmax_bytes = 1\nmax_age = \"forever\"\n", "remote_cache.max_age"},
		{"negative capacity", "[remote_cache]\ntargets = [\"/root/skills\"]\nmax_bytes = -1\nmax_age = \"30s\"\n", "remote_cache.max_bytes"},
		{"zero capacity with targets", "[remote_cache]\ntargets = [\"/root/skills\"]\nmax_age = \"30s\"\n", "remote_cache.max_bytes"},
		{"non integer capacity", "[remote_cache]\ntargets = [\"/root/skills\"]\nmax_bytes = \"big\"\nmax_age = \"30s\"\n", "remote_cache.max_bytes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(tc.src)
			if err == nil {
				t.Fatal("invalid remote cache accepted")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name %s", err, tc.want)
			}
		})
	}
}

func TestRemoteCacheValidate__RejectsProgrammaticInvalidValues(t *testing.T) {
	for _, rc := range []RemoteCache{
		{MaxBytes: -1},
		{MaxAge: 500 * time.Millisecond},
		{Targets: []string{"/root/skills"}, MaxBytes: 0, MaxAge: 30 * time.Second},
		{Targets: []string{"/root/skills"}, MaxBytes: 1},
	} {
		if err := rc.Validate(); err == nil {
			t.Errorf("invalid programmatic cache accepted: %+v", rc)
		}
	}
}
