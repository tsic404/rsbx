package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// env is only an intermediate hop: the command it names is resolved against
// PATH and reported with the exact argv the kernel would build, without any
// execution grant.
func TestEnvInterpreterSplitForms__ResolveCommandAndArgv(t *testing.T) {
	dir := t.TempDir()
	command := covPolicyBinary(t, dir, "taskcmd", "program")
	t.Setenv("PATH", dir)

	cases := []struct {
		name      string
		arguments []string
		wantPath  string
		wantArgv  []string
	}{
		{"split-string", []string{"-S taskcmd --flag 'a b'"}, command, []string{"taskcmd", "--flag", "a b"}},
		{"split-string-long", []string{"--split-string=taskcmd -x"}, command, []string{"taskcmd", "-x"}},
		{"single-word", []string{command}, command, []string{command}},
		{"end-of-options", []string{"-S -- taskcmd"}, command, []string{"taskcmd"}},
		{"ignore-environment", []string{"-S -i -- " + command}, command, []string{command}},
		{"unset-option", []string{"-S -u PATH " + command}, command, []string{command}},
		{"unset-equals", []string{"-S --unset=PATH " + command}, command, []string{command}},
		{"assignment", []string{"-S FOO=1 taskcmd"}, command, []string{"taskcmd"}},
		{"path-assignment", []string{"-S PATH=" + dir + " taskcmd"}, command, []string{"taskcmd"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotPath, gotArgv, err := envInterpreter(c.arguments)
			if err != nil {
				t.Fatal(err)
			}
			if gotPath != c.wantPath || !reflect.DeepEqual(gotArgv, c.wantArgv) {
				t.Fatalf("command = %q %v, want %q %v", gotPath, gotArgv, c.wantPath, c.wantArgv)
			}
		})
	}
}

// Without -S the kernel hands the optional shebang text to env as one argv
// element even when it contains spaces, so no splitting happens.
func TestEnvInterpreterWithoutSplit__KeepsTextAsOneWord(t *testing.T) {
	path, argv, err := envInterpreter([]string{"/bin/sh -e"})
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Clean("/bin/sh -e") || !reflect.DeepEqual(argv, []string{"/bin/sh -e"}) {
		t.Fatalf("command = %q %v", path, argv)
	}
}

// Every shape that cannot be resolved to one concrete host file is an error;
// guessing would turn dependency discovery into an execution decision.
func TestEnvInterpreterUnresolvableForms__ReturnErrors(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	cases := []struct {
		name      string
		arguments []string
		want      string
	}{
		{"no argument", nil, "no interpreter command"},
		{"empty split", []string{"-S  "}, "no interpreter command"},
		{"option only", []string{"-x"}, "cannot be resolved at startup"},
		{"unset without operand", []string{"-S -u"}, "incomplete unset option"},
		{"end of options without command", []string{"-S --"}, "no interpreter command"},
		{"relative path", []string{"-S rel/cmd"}, "not a fixed absolute path"},
		{"not on path", []string{"-S absent-command"}, "not found in PATH"},
		{"assignments only", []string{"-S A=1 B=2"}, "no interpreter command"},
		{"bad split string", []string{"-S \"unterminated"}, "unterminated env -S argument"},
		{"bad long split string", []string{"--split-string=\"unterminated"}, "unterminated env -S argument"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, _, err := envInterpreter(c.arguments); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error = %v, want it to mention %q", err, c.want)
			}
		})
	}
}

// A PATH assigned in the shebang text is used for the lookup; an unset PATH
// falls back to the standard directories rather than the parent environment.
func TestEnvInterpreterPathAssignmentAndUnset__ControlLookup(t *testing.T) {
	dir := t.TempDir()
	command := covPolicyBinary(t, dir, "taskcmd", "program")
	t.Setenv("PATH", "/usr/bin:/bin")
	if got, _, err := envInterpreter([]string{"-S PATH=" + dir + " taskcmd"}); err != nil || got != command {
		t.Fatalf("PATH assignment lookup = %q, %v", got, err)
	}
	if got, _, err := envInterpreter([]string{"-S -u PATH " + command}); err != nil || got != command {
		t.Fatalf("unset PATH lookup = %q, %v", got, err)
	}
}

// -S is a word splitter, not a shell: quotes group text and backslashes escape
// one character, but operators are never evaluated.
func TestSplitEnvArguments__GroupsQuotedWordsAndEscapes(t *testing.T) {
	cases := []struct {
		text string
		want []string
	}{
		{"", nil},
		{"  ", nil},
		{"one two\tthree", []string{"one", "two", "three"}},
		{`"a b" 'c d'`, []string{"a b", "c d"}},
		{`one\ two`, []string{"one two"}},
		{`"a\"b"`, []string{`a"b`}},
		{`'a\b'`, []string{`a\b`}},
		{`"" x`, []string{"", "x"}},
	}
	for _, c := range cases {
		got, err := splitEnvArguments(c.text)
		if err != nil {
			t.Errorf("%q: %v", c.text, err)
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q = %#v, want %#v", c.text, got, c.want)
		}
	}
}

func TestSplitEnvArgumentsUnterminated__Rejected(t *testing.T) {
	for _, text := range []string{`"open`, `'open`, `trailing\`} {
		if _, err := splitEnvArguments(text); err == nil {
			t.Errorf("%q accepted", text)
		}
	}
}

// A seeded env script whose command is another script with an unusable
// shebang fails at the inner hop, naming the dependency that broke.
func TestEnvShebangCommandScriptWithBadShebang__ConstructionFails(t *testing.T) {
	dir := t.TempDir()
	environment := covPolicyBinary(t, dir, "env", "program")
	t.Setenv("PATH", dir)
	broken := filepath.Join(dir, "broken")
	if err := os.WriteFile(broken, []byte("#!rel/interpreter\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "script")
	if err := os.WriteFile(script, []byte("#!"+environment+" -S broken\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := New([]string{script}); err == nil || !strings.Contains(err.Error(), "not absolute") {
		t.Fatalf("error = %v", err)
	}
}
