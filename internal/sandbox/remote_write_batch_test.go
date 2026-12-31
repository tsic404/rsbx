//go:build linux

package sandbox

import (
	"testing"

	"rsbx/internal/config"
)

func TestPrepareRemoteWriteBatch__RejectsInvalidTargetsBeforeStart(t *testing.T) {
	for _, tc := range []struct {
		name string
		t    []string
	}{
		{"relative", []string{"scratch/prepare"}},
		{"root", []string{"/"}},
		{"trailing slash", []string{"/scratch/prepare/"}},
		{"glob", []string{"/scratch/*/prepare"}},
		{"dotdot", []string{"/scratch/../etc"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, cfg := covAPrepareFixture(t)
			cfg.RemoteWriteBatch = config.RemoteWriteBatch{Targets: tc.t}
			if _, err := Prepare(cfg, dir); err == nil {
				t.Fatal("invalid write batch configuration prepared a session")
			}
		})
	}
}

func TestPrepareRemoteWriteBatch__AcceptsValidTargets(t *testing.T) {
	dir, cfg := covAPrepareFixture(t)
	cfg.RemoteWriteBatch = config.RemoteWriteBatch{Targets: []string{"/scratch/prepare"}}
	plan, err := Prepare(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
}
