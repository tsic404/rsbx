package fusefs

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rsbx/internal/proto"
)

// ruleMatrixFixture builds the TC-4c-rules host tree: writable and read-only
// local trees plus the excluded subtrees, and one read-only sibling outside the
// task tree so the read-only declaration list has more than one entry to
// permute.
func ruleMatrixFixture(t *testing.T) (base, tasks, home, extraReadOnly string) {
	t.Helper()
	base = t.TempDir()
	tasks = filepath.Join(base, "tasks")
	home = filepath.Join(tasks, "r", "home")
	extraReadOnly = filepath.Join(base, "extra-readonly")

	mustHostDir(t, filepath.Join(home, "skills", "private", "shared"))
	mustHostDir(t, filepath.Join(home, "tie"))
	mustHostDir(t, filepath.Join(base, "outside"))
	mustHostFile(t, filepath.Join(home, "config"), "host-config", 0o600)
	mustHostFile(t, filepath.Join(home, "skills-extra"), "host-extra", 0o600)
	mustHostFile(t, filepath.Join(home, "skills", "private", "state"), "host-state", 0o600)
	mustHostFile(t, filepath.Join(extraReadOnly, "info"), "host-info", 0o600)
	return base, tasks, home, extraReadOnly
}

func writeRuleMatrixRemote(t *testing.T, remote *mappedRemote, home, base, extraReadOnly string) {
	t.Helper()
	daemonFile(t, remote, filepath.Join(home, "skills", "marker"), []byte("remote-skills"), 0o644)
	daemonFile(t, remote, filepath.Join(home, "skills", "private", "shared", "item"), []byte("remote-item"), 0o644)
	daemonFile(t, remote, filepath.Join(home, "tie", "file"), []byte("remote-tie"), 0o644)
	daemonFile(t, remote, filepath.Join(base, "outside", "marker"), []byte("remote-outside"), 0o644)
	daemonFile(t, remote, filepath.Join(extraReadOnly, "info"), []byte("remote-info"), 0o644)
}

// assertRuleMatrix checks the frozen TC-4c-rules outcomes on one layout.
func assertRuleMatrix(t *testing.T, root *Node, home, base, extraReadOnly string) {
	t.Helper()
	for _, tc := range []struct{ path, want string }{
		{filepath.Join(home, "config"), "host-config"},
		{filepath.Join(home, "skills-extra"), "host-extra"},
		{filepath.Join(home, "skills", "private", "state"), "host-state"},
		{filepath.Join(extraReadOnly, "info"), "host-info"},
	} {
		node, _ := lookupNode(t, root, tc.path)
		requireBacking(t, node, tc.path, sourceHost, true)
		if got := string(readNode(t, node)); got != tc.want {
			t.Fatalf("%s read %q, want %q", tc.path, got, tc.want)
		}
	}
	for _, tc := range []struct{ path, want string }{
		{filepath.Join(home, "skills", "marker"), "remote-skills"},
		{filepath.Join(home, "skills", "private", "shared", "item"), "remote-item"},
		{filepath.Join(home, "tie", "file"), "remote-tie"},
		{filepath.Join(base, "outside", "marker"), "remote-outside"},
	} {
		node, _ := lookupNode(t, root, tc.path)
		requireBacking(t, node, tc.path, sourceRemote, false)
		if got := string(readNode(t, node)); got != tc.want {
			t.Fatalf("%s read %q, want %q", tc.path, got, tc.want)
		}
	}
	homeNode, _ := lookupNode(t, root, home)
	requireListed(t, homeNode, "config", "skills", "skills-extra", "tie")
	requireListedMode(t, homeNode, "config", proto.SIFREG)
	requireListedMode(t, homeNode, "skills-extra", proto.SIFREG)
	requireListedMode(t, homeNode, "skills", proto.SIFDIR|0o755)
	requireListedMode(t, homeNode, "tie", proto.SIFDIR|0o755)

	skillsNode, _ := lookupNode(t, root, filepath.Join(home, "skills"))
	requireListed(t, skillsNode, "private", "marker")
	requireListedMode(t, skillsNode, "private", proto.SIFDIR|0o755)
	requireListedMode(t, skillsNode, "marker", proto.SIFREG|0o644)

	privateNode, _ := lookupNode(t, root, filepath.Join(home, "skills", "private"))
	requireListed(t, privateNode, "state", "shared")
	requireListedMode(t, privateNode, "state", proto.SIFREG)
	requireListedMode(t, privateNode, "shared", proto.SIFDIR|0o755)
}

// observeRuleMatrix returns a deterministic digest of the routing decisions and
// listings the matrix produces, so two declaration orders can be compared byte
// for byte.
func observeRuleMatrix(t *testing.T, root *Node, home, base, extraReadOnly string) string {
	t.Helper()
	var lines []string
	for _, p := range []string{
		filepath.Join(home, "config"),
		filepath.Join(home, "skills-extra"),
		filepath.Join(home, "skills", "private", "state"),
		filepath.Join(extraReadOnly, "info"),
		filepath.Join(home, "skills", "marker"),
		filepath.Join(home, "skills", "private", "shared", "item"),
		filepath.Join(home, "tie", "file"),
		filepath.Join(base, "outside", "marker"),
	} {
		node, _ := lookupNode(t, root, p)
		lines = append(lines, fmt.Sprintf("%s kind=%d ro=%t content=%q", p, node.src.kind, node.src.readOnly, string(readNode(t, node))))
	}
	for _, dir := range []string{
		home,
		filepath.Join(home, "skills"),
		filepath.Join(home, "skills", "private"),
		extraReadOnly,
	} {
		node, _ := lookupNode(t, root, dir)
		names := listedNames(t, node)
		listed := make([]string, 0, len(names))
		for _, name := range []string{"config", "skills", "skills-extra", "tie", "private", "marker", "state", "shared", "info"} {
			if !names[name] {
				continue
			}
			mode, _ := listedMode(t, node, name)
			listed = append(listed, fmt.Sprintf("%s=%o", name, mode))
		}
		lines = append(lines, fmt.Sprintf("%s list=%s", dir, strings.Join(listed, ",")))
	}
	return strings.Join(lines, "\n")
}

// TestExcludeDeclarations__PermutedRulesProduceIdenticalResults pins C-6
// order-independent: the writable, read-only and exclusion declarations may be
// given in any order, and the rule matrix (owning side, read-only ownership,
// listings and entry types) is the same.
func TestExcludeDeclarations__PermutedRulesProduceIdenticalResults(t *testing.T) {
	base, tasks, home, extraReadOnly := ruleMatrixFixture(t)

	writable := []string{
		filepath.Join(tasks, "*", "home"),
		filepath.Join(home, "skills", "private"),
		filepath.Join(home, "tie"),
	}
	readOnly := []string{home, extraReadOnly}
	excludes := []string{
		filepath.Join(tasks, "*", "home", "skills"),
		filepath.Join(home, "skills", "private", "shared"),
		filepath.Join(tasks, "*", "home", "tie"),
		filepath.Join(base, "outside"),
	}

	variants := []struct {
		name     string
		writable []string
		readOnly []string
		excludes []string
	}{
		{"declared", writable, readOnly, excludes},
		{"reversed", reverseOrder(writable), reverseOrder(readOnly), reverseOrder(excludes)},
		{"rotate-one", rotateOrder(writable, 1), rotateOrder(readOnly, 1), rotateOrder(excludes, 1)},
		{"rotate-two", rotateOrder(writable, 2), rotateOrder(readOnly, 1), rotateOrder(excludes, 2)},
	}

	var want string
	for _, variant := range variants {
		lay := excludeLayout(t, variant.writable, variant.readOnly, variant.excludes)
		root, remote := sourceRoot(t, lay)
		writeRuleMatrixRemote(t, remote, home, base, extraReadOnly)

		assertRuleMatrix(t, root, home, base, extraReadOnly)
		got := observeRuleMatrix(t, root, home, base, extraReadOnly)
		if want == "" {
			want = got
			continue
		}
		if got != want {
			t.Fatalf("%s declarations produced a different matrix:\n%s\nwant:\n%s", variant.name, got, want)
		}
	}
}

func reverseOrder(list []string) []string {
	out := make([]string, len(list))
	for i, v := range list {
		out[len(list)-1-i] = v
	}
	return out
}

func rotateOrder(list []string, n int) []string {
	if len(list) == 0 {
		return list
	}
	n %= len(list)
	out := make([]string, 0, len(list))
	out = append(out, list[n:]...)
	return append(out, list[:n]...)
}

// TestExcludeDeclarations__SameNameAssetsAndSessionFacilitiesStayDeclared pins
// C-6: exceptions never change snapshot assets or session facilities. Even when
// an exclusion covers the whole area and the daemon holds same-named entries,
// a compiled executable/runtime asset is still served from this machine and a
// synthetic session facility is still answered by the mount itself, while a
// plain name under the same exclusion is answered by the daemon.
func TestExcludeDeclarations__SameNameAssetsAndSessionFacilitiesStayDeclared(t *testing.T) {
	base := t.TempDir()
	asset := filepath.Join(base, "program")
	library := filepath.Join(base, "library")
	facilityDir := filepath.Join(base, "session")
	facilityFile := filepath.Join(facilityDir, "helper")
	plain := filepath.Join(base, "plain")
	mustHostFile(t, asset, "host-program", 0o755)
	mustHostFile(t, library, "host-library", 0o644)

	lay := excludeLayout(t, []string{base}, nil, []string{base})
	lay.ExecPaths = []string{asset}
	lay.RuntimePaths = []string{library}
	lay.LocalExec = func(p string) bool { return p == asset }
	lay.Synthetic = []string{facilityDir}
	lay.SyntheticFiles = []string{facilityFile}

	root, remote := sourceRoot(t, lay)
	daemonFile(t, remote, asset, []byte("remote-program"), 0o755)
	daemonFile(t, remote, library, []byte("remote-library"), 0o644)
	daemonFile(t, remote, facilityFile, []byte("remote-helper"), 0o600)
	daemonFile(t, remote, plain, []byte("remote-plain"), 0o644)

	assetNode, _ := lookupNode(t, root, asset)
	requireBacking(t, assetNode, asset, sourceHost, true)
	if got := string(readNode(t, assetNode)); got != "host-program" {
		t.Fatalf("asset read %q, want host-program", got)
	}

	libraryNode, _ := lookupNode(t, root, library)
	requireBacking(t, libraryNode, library, sourceHost, true)
	if got := string(readNode(t, libraryNode)); got != "host-library" {
		t.Fatalf("runtime asset read %q, want host-library", got)
	}

	facilityNode, facilityEntry := lookupNode(t, root, facilityDir)
	requireBacking(t, facilityNode, facilityDir, sourceSynthetic, true)
	if facilityEntry.Mode != proto.SIFDIR|0o755 {
		t.Fatalf("facility mode %o, want %o", facilityEntry.Mode, proto.SIFDIR|0o755)
	}

	helperNode, helperEntry := lookupNode(t, root, facilityFile)
	requireBacking(t, helperNode, facilityFile, sourceSynthetic, true)
	if helperEntry.Mode != proto.SIFREG|0o600 {
		t.Fatalf("helper mode %o, want %o", helperEntry.Mode, proto.SIFREG|0o600)
	}
	if got := string(readNode(t, helperNode)); got != "" {
		t.Fatalf("helper placeholder read %q, want empty", got)
	}

	plainNode, _ := lookupNode(t, root, plain)
	requireBacking(t, plainNode, plain, sourceRemote, false)
	if got := string(readNode(t, plainNode)); got != "remote-plain" {
		t.Fatalf("plain name read %q, want remote-plain", got)
	}
}

// TestExcludeDeclarations__DeclarationAndRefreshTransferNothing pins C-6:
// declaring the exceptions or refreshing the view must not upload, copy or move
// a file on either side. It records every daemon request issued while looking
// up local, remote and late-root names and listing mixed directories, and
// compares both trees before and after.
func TestExcludeDeclarations__DeclarationAndRefreshTransferNothing(t *testing.T) {
	base := t.TempDir()
	tasks := filepath.Join(base, "tasks")
	home := filepath.Join(tasks, "pre", "home")

	mustHostFile(t, filepath.Join(home, "config"), "host-config", 0o600)
	mustHostFile(t, filepath.Join(home, "skills", "private", "state"), "host-state", 0o600)
	lateHome := filepath.Join(tasks, "late", "home")
	mustHostFile(t, filepath.Join(lateHome, "late-config"), "host-late", 0o600)

	lay := excludeLayout(t,
		[]string{filepath.Join(tasks, "*", "home"), filepath.Join(home, "skills", "private")},
		nil,
		[]string{filepath.Join(tasks, "*", "home", "skills")},
	)
	root, remote := sourceRoot(t, lay)
	daemonFile(t, remote, filepath.Join(home, "skills", "marker"), []byte("remote-marker"), 0o644)
	remote.calls = nil
	hostBefore := treeDigest(t, base)
	remoteBefore := treeDigest(t, remote.root)

	configNode, _ := lookupNode(t, root, filepath.Join(home, "config"))
	requireBacking(t, configNode, filepath.Join(home, "config"), sourceHost, false)
	if got := string(readNode(t, configNode)); got != "host-config" {
		t.Fatalf("local sibling read %q, want host-config", got)
	}
	stateNode, _ := lookupNode(t, root, filepath.Join(home, "skills", "private", "state"))
	requireBacking(t, stateNode, filepath.Join(home, "skills", "private", "state"), sourceHost, false)
	markerNode, _ := lookupNode(t, root, filepath.Join(home, "skills", "marker"))
	requireBacking(t, markerNode, filepath.Join(home, "skills", "marker"), sourceRemote, false)
	if got := string(readNode(t, markerNode)); got != "remote-marker" {
		t.Fatalf("exception read %q, want remote-marker", got)
	}
	// A matching late root created after the mount: the first access refreshes
	// the dynamic tree and must still not move anything across.
	lateNode, _ := lookupNode(t, root, filepath.Join(lateHome, "late-config"))
	requireBacking(t, lateNode, filepath.Join(lateHome, "late-config"), sourceHost, false)
	if got := string(readNode(t, lateNode)); got != "host-late" {
		t.Fatalf("late root read %q, want host-late", got)
	}

	homeNode, _ := lookupNode(t, root, home)
	requireListed(t, homeNode, "config", "skills")
	skillsNode, _ := lookupNode(t, root, filepath.Join(home, "skills"))
	requireListed(t, skillsNode, "private", "marker")

	if len(remote.calls) == 0 {
		t.Fatal("no daemon request was recorded; the no-transfer assertion would be vacuous")
	}
	for _, request := range remote.calls {
		switch request.Op {
		case proto.FxMkdir, proto.FxUnlink, proto.FxRename, proto.FxTruncate, proto.FxChmod,
			proto.FxSymlink, proto.FxLink, proto.FxRmdir, proto.FxUtimes, proto.FxSetlk, proto.FxSetlkw,
			proto.FxPwrite, proto.FxFsync, proto.FxFtruncate, proto.FxFchmod, proto.FxFutimes:
			t.Fatalf("declaration/refresh issued mutating op %v for %s", request.Op, request.Path)
		}
		if request.Op == proto.FxOpen && request.Flags&uint32(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC) != 0 {
			t.Fatalf("declaration/refresh issued write open %+v", request)
		}
	}
	if got := treeDigest(t, base); got != hostBefore {
		t.Fatalf("host tree changed after declaring and refreshing:\nbefore\n%s\nafter\n%s", hostBefore, got)
	}
	if got := treeDigest(t, remote.root); got != remoteBefore {
		t.Fatalf("remote tree changed after declaring and refreshing:\nbefore\n%s\nafter\n%s", remoteBefore, got)
	}
}

// treeDigest walks a tree and returns one deterministic line per directory and
// file, including file bytes, so equality means nothing was created, replaced,
// moved or removed anywhere below the root.
func treeDigest(t *testing.T, root string) string {
	t.Helper()
	var lines []string
	var walk func(dir string)
	walk = func(dir string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, entry := range entries {
			full := filepath.Join(dir, entry.Name())
			rel, _ := filepath.Rel(root, full)
			if entry.IsDir() {
				lines = append(lines, rel+"/")
				walk(full)
				continue
			}
			data, err := os.ReadFile(full)
			if err != nil {
				t.Fatalf("read %s: %v", rel, err)
			}
			lines = append(lines, fmt.Sprintf("%s:%x", rel, data))
		}
	}
	walk(root)
	return strings.Join(lines, "\n")
}
