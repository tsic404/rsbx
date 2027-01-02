package config

import (
	"strings"
	"testing"
	"time"
)

func TestParseRemoteCache__MetadataTargetsAndMetadataMaxAge(t *testing.T) {
	cfg, err := Parse(`
[remote_cache]
metadata_targets = ["/data/cachetest", "/tasks/*/home"]
max_bytes = 1048576
metadata_max_age = "30s"
`)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.RemoteCache.MetadataTargets) != 2 || cfg.RemoteCache.MetadataTargets[1] != "/tasks/*/home" {
		t.Fatalf("metadata_targets = %v", cfg.RemoteCache.MetadataTargets)
	}
	if cfg.RemoteCache.MetadataMaxAge != 30*time.Second {
		t.Fatalf("metadata_max_age = %v", cfg.RemoteCache.MetadataMaxAge)
	}
	if len(cfg.RemoteCache.Targets) != 0 || cfg.RemoteCache.MaxAge != 0 {
		t.Fatalf("content cache unexpectedly configured: %+v", cfg.RemoteCache)
	}
}

func TestParseRemoteCache__ContentAndMetadataTargetsTogether(t *testing.T) {
	cfg, err := Parse(`
[remote_cache]
targets = ["/data"]
metadata_targets = ["/data/cachetest"]
max_bytes = 1048576
max_age = "10s"
metadata_max_age = "30s"
`)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RemoteCache.MaxAge != 10*time.Second || cfg.RemoteCache.MetadataMaxAge != 30*time.Second {
		t.Fatalf("ttls = %+v", cfg.RemoteCache)
	}
	if len(cfg.RemoteCache.Targets) != 1 || len(cfg.RemoteCache.MetadataTargets) != 1 {
		t.Fatalf("targets = %+v", cfg.RemoteCache)
	}
}

func TestRemoteCacheValidate__RejectsMetadataMatrixViolations(t *testing.T) {
	for _, tc := range []struct {
		name string
		want string
		rc   RemoteCache
	}{
		{"metadata targets need metadata max age", "remote_cache.metadata_max_age", RemoteCache{MetadataTargets: []string{"/root/meta"}, MaxBytes: 1}},
		{"metadata max age below bound", "remote_cache.metadata_max_age", RemoteCache{MetadataTargets: []string{"/root/meta"}, MaxBytes: 1, MetadataMaxAge: 500 * time.Millisecond}},
		{"metadata targets need positive capacity", "remote_cache.max_bytes", RemoteCache{MetadataTargets: []string{"/root/meta"}, MaxBytes: 0, MetadataMaxAge: 30 * time.Second}},
		{"metadata ttl without metadata targets", "remote_cache.metadata_max_age", RemoteCache{Targets: []string{"/root/skills"}, MaxBytes: 1, MaxAge: 30 * time.Second, MetadataMaxAge: 30 * time.Second}},
		{"content ttl without content targets", "remote_cache.max_age", RemoteCache{MetadataTargets: []string{"/root/meta"}, MaxBytes: 1, MetadataMaxAge: 30 * time.Second, MaxAge: 30 * time.Second}},
		{"metadata relative target", "remote_cache.metadata_targets[0]", RemoteCache{MetadataTargets: []string{"root/meta"}, MaxBytes: 1, MetadataMaxAge: 30 * time.Second}},
		{"metadata traversal target", "remote_cache.metadata_targets[0]", RemoteCache{MetadataTargets: []string{"/root/../etc"}, MaxBytes: 1, MetadataMaxAge: 30 * time.Second}},
		{"metadata bad pattern", "remote_cache.metadata_targets[0]", RemoteCache{MetadataTargets: []string{"/root/[bad"}, MaxBytes: 1, MetadataMaxAge: 30 * time.Second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.rc.Validate()
			if err == nil {
				t.Fatal("invalid remote cache accepted")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name %s", err, tc.want)
			}
		})
	}
}

func TestParseRemoteCache__RejectsInvalidMetadataSettings(t *testing.T) {
	for _, tc := range []struct {
		name string
		src  string
		want string
	}{
		{"relative metadata target", "[remote_cache]\nmetadata_targets = [\"root/meta\"]\nmax_bytes = 1\nmetadata_max_age = \"30s\"\n", "remote_cache.metadata_targets[0]"},
		{"missing metadata max age", "[remote_cache]\nmetadata_targets = [\"/root/meta\"]\nmax_bytes = 1\n", "remote_cache.metadata_max_age"},
		{"metadata max age one second", "[remote_cache]\nmetadata_targets = [\"/root/meta\"]\nmax_bytes = 1\nmetadata_max_age = \"1s\"\n", "remote_cache.metadata_max_age"},
		{"metadata max age unparsable", "[remote_cache]\nmetadata_targets = [\"/root/meta\"]\nmax_bytes = 1\nmetadata_max_age = \"forever\"\n", "remote_cache.metadata_max_age"},
		{"metadata max age without metadata targets", "[remote_cache]\nmetadata_max_age = \"30s\"\n", "remote_cache.metadata_max_age"},
		{"max age without content targets", "[remote_cache]\nmax_age = \"30s\"\n", "remote_cache.max_age"},
		{"both targets need metadata max age", "[remote_cache]\ntargets = [\"/root/skills\"]\nmetadata_targets = [\"/root/meta\"]\nmax_bytes = 1\nmax_age = \"30s\"\n", "remote_cache.metadata_max_age"},
		{"both targets need content max age", "[remote_cache]\ntargets = [\"/root/skills\"]\nmetadata_targets = [\"/root/meta\"]\nmax_bytes = 1\nmetadata_max_age = \"30s\"\n", "remote_cache.max_age"},
		{"zero capacity with metadata targets", "[remote_cache]\nmetadata_targets = [\"/root/meta\"]\nmetadata_max_age = \"30s\"\n", "remote_cache.max_bytes"},
	} {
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
