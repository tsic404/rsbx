//go:build linux

package sandbox

import (
	"testing"
	"time"

	"rsbx/internal/config"
	"rsbx/internal/fusefs"
)

func TestPrepareRemoteCache__RejectsInvalidSettingBeforeStart(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*config.Config)
	}{
		{"relative target", func(c *config.Config) {
			c.RemoteCache = config.RemoteCache{Targets: []string{"root/skills"}, MaxBytes: 1, MaxAge: 30 * time.Second}
		}},
		{"negative capacity", func(c *config.Config) {
			c.RemoteCache = config.RemoteCache{Targets: []string{"/root/skills"}, MaxBytes: -1, MaxAge: 30 * time.Second}
		}},
		{"missing max age", func(c *config.Config) {
			c.RemoteCache = config.RemoteCache{Targets: []string{"/root/skills"}, MaxBytes: 1}
		}},
		{"max age too short", func(c *config.Config) {
			c.RemoteCache = config.RemoteCache{Targets: []string{"/root/skills"}, MaxBytes: 1, MaxAge: time.Second}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, cfg := covAPrepareFixture(t)
			tc.set(cfg)
			if _, err := Prepare(cfg, dir); err == nil {
				t.Fatal("invalid remote cache configuration prepared a session")
			}
		})
	}
}

func TestPrepareRemoteCache__LayoutCarriesPolicyOnlyWhenConfigured(t *testing.T) {
	dir, cfg := covAPrepareFixture(t)
	plan, err := Prepare(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	if lay := plan.Layout(); lay.RemoteCache != nil {
		t.Fatalf("default layout carries a cache policy: %+v", lay.RemoteCache)
	}

	cfg.RemoteCache = config.RemoteCache{Targets: []string{"/root/skills"}, MaxBytes: 1024, MaxAge: 30 * time.Second}
	plan, err = Prepare(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	rc := plan.Layout().RemoteCache
	if rc == nil || len(rc.Targets) != 1 || rc.Targets[0] != "/root/skills" || rc.MaxBytes != 1024 || rc.MaxAge != 30*time.Second {
		t.Fatalf("layout cache policy = %+v", rc)
	}
}

func TestRemoteCachePolicy__CompilesIntoLayout(t *testing.T) {
	cfg := config.Default()
	cfg.RemoteCache = config.RemoteCache{Targets: []string{"/root/skills"}, MaxBytes: 1024, MaxAge: 30 * time.Second}
	policy := remoteCachePolicy(cfg.RemoteCache)
	if policy == nil || policy.MaxBytes != 1024 || policy.MaxAge != 30*time.Second {
		t.Fatalf("policy = %+v", policy)
	}
	if remoteCachePolicy(config.RemoteCache{}) != nil {
		t.Fatal("empty remote cache produced a policy")
	}
	var _ *fusefs.RemoteCachePolicy = policy
}
