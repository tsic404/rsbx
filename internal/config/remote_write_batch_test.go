package config

import (
	"strings"
	"testing"
)

func TestParseRemoteWriteBatch__AcceptsAbsoluteDirectoryPrefixes(t *testing.T) {
	cfg, err := Parse(`
[remote_write_batch]
targets = ["/scratch/prepare", "/work/out"]
`)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.RemoteWriteBatch.Targets) != 2 || cfg.RemoteWriteBatch.Targets[0] != "/scratch/prepare" || cfg.RemoteWriteBatch.Targets[1] != "/work/out" {
		t.Fatalf("targets = %v", cfg.RemoteWriteBatch.Targets)
	}
}

func TestRemoteWriteBatchDefault__StaysOff(t *testing.T) {
	cfg, err := Parse("")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.RemoteWriteBatch.Targets) != 0 {
		t.Fatalf("default targets = %v", cfg.RemoteWriteBatch.Targets)
	}
	if err := cfg.RemoteWriteBatch.Validate(); err != nil {
		t.Fatalf("default batch config rejected: %v", err)
	}
	cfg, err = Parse("[remote_write_batch]\ntargets = []\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.RemoteWriteBatch.Targets) != 0 {
		t.Fatalf("empty targets = %v", cfg.RemoteWriteBatch.Targets)
	}
}

func TestRemoteWriteBatchValidation__RejectsInvalidEntries(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{"invalid type string", "[remote_write_batch]\ntargets = \"/scratch/prepare\"\n", "remote_write_batch.targets"},
		{"invalid type integer", "[remote_write_batch]\ntargets = 12\n", "remote_write_batch.targets"},
		{"empty target", "[remote_write_batch]\ntargets = [\"\"]\n", "remote_write_batch.targets[0]"},
		{"relative target", "[remote_write_batch]\ntargets = [\"scratch/prepare\"]\n", "remote_write_batch.targets[0]"},
		{"root target", "[remote_write_batch]\ntargets = [\"/\"]\n", "remote_write_batch.targets[0]"},
		{"trailing slash", "[remote_write_batch]\ntargets = [\"/scratch/prepare/\"]\n", "remote_write_batch.targets[0]"},
		{"empty segment", "[remote_write_batch]\ntargets = [\"/scratch//prepare\"]\n", "remote_write_batch.targets[0]"},
		{"dot segment", "[remote_write_batch]\ntargets = [\"/scratch/./prepare\"]\n", "remote_write_batch.targets[0]"},
		{"dotdot segment", "[remote_write_batch]\ntargets = [\"/scratch/../etc\"]\n", "remote_write_batch.targets[0]"},
		{"glob", "[remote_write_batch]\ntargets = [\"/tasks/*/out\"]\n", "remote_write_batch.targets[0]"},
		{"unknown key", "[remote_write_batch]\ntarget = [\"/scratch/prepare\"]\n", "remote_write_batch.target"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(tc.src)
			if err == nil {
				t.Fatal("invalid write batch configuration accepted")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name %s", err, tc.want)
			}
		})
	}
}

func TestRemoteWriteBatchValidate__RejectsProgrammaticInvalidValues(t *testing.T) {
	for _, rb := range []RemoteWriteBatch{
		{Targets: []string{"relative"}},
		{Targets: []string{"/"}},
		{Targets: []string{"/scratch/prepare/"}},
	} {
		if err := rb.Validate(); err == nil {
			t.Errorf("invalid programmatic batch accepted: %+v", rb)
		}
	}
}
