//go:build linux

package sandbox

import (
	"testing"
	"time"

	"rsbx/internal/config"
)

func TestRemoteCachePolicy__CarriesMetadataTargetsOnly(t *testing.T) {
	policy := remoteCachePolicy(config.RemoteCache{MetadataTargets: []string{"/data/cachetest"}, MaxBytes: 2048, MetadataMaxAge: 30 * time.Second})
	if policy == nil || len(policy.Targets) != 0 || len(policy.MetadataTargets) != 1 || policy.MetadataTargets[0] != "/data/cachetest" || policy.MetadataMaxAge != 30*time.Second || policy.MaxBytes != 2048 {
		t.Fatalf("metadata-only policy = %+v", policy)
	}
	if remoteCachePolicy(config.RemoteCache{MetadataTargets: []string{"  "}}) != nil {
		t.Fatal("blank metadata targets produced a policy")
	}
}

func TestPrepareRemoteCache__RejectsInvalidMetadataSettingBeforeStart(t *testing.T) {
	for _, tc := range []struct {
		name string
		rc   config.RemoteCache
	}{
		{"missing metadata max age", config.RemoteCache{MetadataTargets: []string{"/data/meta"}, MaxBytes: 1}},
		{"metadata max age too short", config.RemoteCache{MetadataTargets: []string{"/data/meta"}, MaxBytes: 1, MetadataMaxAge: time.Second}},
		{"relative metadata target", config.RemoteCache{MetadataTargets: []string{"data/meta"}, MaxBytes: 1, MetadataMaxAge: 30 * time.Second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, cfg := covAPrepareFixture(t)
			cfg.RemoteCache = tc.rc
			if _, err := Prepare(cfg, dir); err == nil {
				t.Fatal("invalid metadata cache configuration prepared a session")
			}
		})
	}
}

func TestPrepareRemoteCache__LayoutCarriesMetadataPolicy(t *testing.T) {
	dir, cfg := covAPrepareFixture(t)
	cfg.RemoteCache = config.RemoteCache{MetadataTargets: []string{"/data/meta"}, MaxBytes: 4096, MetadataMaxAge: 30 * time.Second}
	plan, err := Prepare(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	rc := plan.Layout().RemoteCache
	if rc == nil || len(rc.MetadataTargets) != 1 || rc.MetadataTargets[0] != "/data/meta" || rc.MetadataMaxAge != 30*time.Second || rc.MaxBytes != 4096 || len(rc.Targets) != 0 {
		t.Fatalf("layout metadata cache policy = %+v", rc)
	}
}
