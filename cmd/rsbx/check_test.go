package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type checkDocument struct {
	Config string `json:"config"`
	Paths  []struct {
		Path        string `json:"path"`
		Source      string `json:"source"`
		ReadOnly    bool   `json:"read_only"`
		Exists      *bool  `json:"exists"`
		MatchStatus string `json:"match_status"`
	} `json:"paths"`
	Errors []struct {
		Field   string  `json:"field"`
		Path    *string `json:"path"`
		Kind    string  `json:"kind"`
		Message string  `json:"message"`
	} `json:"errors"`
}

func writeCheckToml(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func runCheckForTest(t *testing.T, args ...string) (int, checkDocument, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := runCheckTo(args, &out, &errOut)
	var doc checkDocument
	if out.Len() > 0 {
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("stdout is not JSON: %v\n%s", err, out.String())
		}
	}
	return code, doc, errOut.String()
}

func TestRunCheck__ValidConfigEmitsJSONAndExitsZero(t *testing.T) {
	tree := filepath.Join(t.TempDir(), "tree")
	if err := os.Mkdir(tree, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := writeCheckToml(t, "[local]\nlocalize_resolver = false\npaths = [\""+tree+"\"]\n")
	code, doc, stderr := runCheckForTest(t, "--config", cfg)
	if code != 0 || stderr != "" {
		t.Fatalf("exit=%d stderr=%q, want 0 and empty", code, stderr)
	}
	if doc.Config != cfg {
		t.Fatalf("config = %q, want %q", doc.Config, cfg)
	}
	if len(doc.Paths) != 1 || doc.Paths[0].Path != tree || doc.Paths[0].Source != "local" ||
		doc.Paths[0].Exists == nil || !*doc.Paths[0].Exists || doc.Paths[0].MatchStatus != "declaration" {
		t.Fatalf("paths = %+v, want one local declaration", doc.Paths)
	}
	if len(doc.Errors) != 0 {
		t.Fatalf("errors = %+v, want none", doc.Errors)
	}
}

func TestRunCheck__SourceConflictExitsNonZero(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := writeCheckToml(t, "[local]\nlocalize_resolver = false\npaths = [\""+file+"\"]\n")
	code, doc, _ := runCheckForTest(t, "--config", cfg)
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if len(doc.Errors) != 1 || doc.Errors[0].Kind != "source_conflict" || doc.Errors[0].Field != "local.paths" ||
		doc.Errors[0].Path == nil || *doc.Errors[0].Path != file {
		t.Fatalf("errors = %+v, want one local.paths source_conflict for %s", doc.Errors, file)
	}
}

func TestRunCheck__MissingConfigReportsConfigMissing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent.toml")
	code, doc, _ := runCheckForTest(t, "--config", missing)
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if len(doc.Errors) != 1 || doc.Errors[0].Kind != "config_missing" || doc.Errors[0].Path != nil {
		t.Fatalf("errors = %+v, want one config_missing with null path", doc.Errors)
	}
}

func TestRunCheck__UnexpectedArgumentExitsTwo(t *testing.T) {
	code, _, stderr := runCheckForTest(t, "extra")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr, "unexpected argument") {
		t.Fatalf("stderr = %q, want unexpected argument notice", stderr)
	}
}

func TestCheckSubcommand__MainDispatchesAndReportsExitCode(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := writeCheckToml(t, "[local]\nlocalize_resolver = false\npaths = [\""+file+"\"]\n")
	t.Setenv("RSBX_TEST_CHECK_CONFIG", cfg)
	code, output := rsbxTestRunMainHelper(t, "check")
	if code != 1 {
		t.Fatalf("exit = %d, want 1: %s", code, output)
	}
	var doc checkDocument
	if err := json.Unmarshal([]byte(strings.TrimSpace(output)), &doc); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, output)
	}
	if len(doc.Errors) != 1 || doc.Errors[0].Kind != "source_conflict" {
		t.Fatalf("errors = %+v, want one source_conflict", doc.Errors)
	}
}
