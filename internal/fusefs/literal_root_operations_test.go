package fusefs

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/hanwen/go-fuse/v2/fuse"
)

func literalRootLayout(t *testing.T, paths, excludes []string) *Layout {
	t.Helper()
	return excludeLayout(t, paths, nil, excludes)
}

func TestLiteralRootAllocation__NonDirectoryFailsAndMissingStaysLocal(t *testing.T) {
	t.Run("non-directory literal roots fail allocation", func(t *testing.T) {
		base := t.TempDir()
		file := filepath.Join(base, "file")
		mustHostFile(t, file, "host-file", 0o644)
		target := filepath.Join(base, "target")
		mustHostDir(t, target)
		link := filepath.Join(base, "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		dangling := filepath.Join(base, "dangling")
		if err := os.Symlink(filepath.Join(base, "absent"), dangling); err != nil {
			t.Fatal(err)
		}
		loopA := filepath.Join(base, "loop-a")
		loopB := filepath.Join(base, "loop-b")
		if err := os.Symlink(loopB, loopA); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(loopA, loopB); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{file, link, dangling, loopA} {
			lay := literalRootLayout(t, []string{p}, nil)
			root := NewRoot(lay)
			if err := root.Err(); err == nil {
				root.Close()
				t.Fatalf("allocation accepted non-directory literal root %s", p)
			}
			root.Close()
		}
	})

	t.Run("missing literal root answers ENOENT without remote fallback", func(t *testing.T) {
		base := t.TempDir()
		missing := filepath.Join(base, "a")
		lay := literalRootLayout(t, []string{missing}, nil)
		root, remote := sourceRoot(t, lay)
		marker := filepath.Join(missing, "marker")
		daemonFile(t, remote, marker, []byte("remote-a"), 0o644)

		baseNode, _ := lookupNode(t, root, base)
		if _, _, errno := lookupChild(t, baseNode, "a"); errno != syscall.ENOENT {
			t.Fatalf("lookup missing literal root errno=%v, want ENOENT", errno)
		}
		if got, err := os.ReadFile(remote.host(marker)); err != nil || string(got) != "remote-a" {
			t.Fatalf("remote marker = %q, %v, want untouched", got, err)
		}
		var out fuse.EntryOut
		if _, errno := baseNode.Mkdir(context.Background(), "a", 0o755, &out); errno != 0 {
			t.Fatalf("mkdir missing literal root errno=%v, want success", errno)
		}
		if info, err := os.Lstat(missing); err != nil || !info.IsDir() {
			t.Fatalf("created literal root: %v, %v", info, err)
		}
		created, _ := lookupNode(t, root, missing)
		requireBacking(t, created, missing, sourceHost, false)
	})

	t.Run("excluded literal root belongs to remote", func(t *testing.T) {
		base := t.TempDir()
		excluded := filepath.Join(base, "a")
		mustHostFile(t, excluded, "host-content", 0o644)
		lay := literalRootLayout(t, []string{excluded}, []string{excluded})
		root, remote := sourceRoot(t, lay)
		daemonFile(t, remote, excluded, []byte("remote-content"), 0o644)

		node, _ := lookupNode(t, root, excluded)
		requireBacking(t, node, excluded, sourceRemote, false)
		if got := string(readNode(t, node)); got != "remote-content" {
			t.Fatalf("excluded literal read = %q, want remote-content", got)
		}
		if got, err := os.ReadFile(excluded); err != nil || string(got) != "host-content" {
			t.Fatalf("host same-name file = %q, %v, want untouched host-content", got, err)
		}
	})
}

func TestLiteralRootDelete__ReturnsRequiredErrors(t *testing.T) {
	t.Run("root unlink is EISDIR", func(t *testing.T) {
		base := t.TempDir()
		rootDir := filepath.Join(base, "a")
		mustHostDir(t, rootDir)
		lay := literalRootLayout(t, []string{rootDir}, nil)
		root, remote := sourceRoot(t, lay)
		daemonFile(t, remote, filepath.Join(rootDir, "marker"), []byte("remote-a"), 0o644)

		baseNode, _ := lookupNode(t, root, base)
		if _, _, errno := lookupChild(t, baseNode, "a"); errno != 0 {
			t.Fatalf("lookup a: %v", errno)
		}
		if errno := baseNode.Unlink(context.Background(), "a"); errno != syscall.EISDIR {
			t.Fatalf("unlink root errno=%v, want EISDIR", errno)
		}
		if info, err := os.Lstat(rootDir); err != nil || !info.IsDir() {
			t.Fatalf("host root after unlink: %v, %v", info, err)
		}
	})

	t.Run("non-empty root rmdir is ENOTEMPTY", func(t *testing.T) {
		base := t.TempDir()
		rootDir := filepath.Join(base, "a")
		mustHostFile(t, filepath.Join(rootDir, "host"), "host-content", 0o644)
		lay := literalRootLayout(t, []string{rootDir}, nil)
		root, _ := sourceRoot(t, lay)
		baseNode, _ := lookupNode(t, root, base)
		if _, _, errno := lookupChild(t, baseNode, "a"); errno != 0 {
			t.Fatalf("lookup a: %v", errno)
		}
		if errno := baseNode.Rmdir(context.Background(), "a"); errno != syscall.ENOTEMPTY {
			t.Fatalf("rmdir non-empty root errno=%v, want ENOTEMPTY", errno)
		}
		if got, err := os.ReadFile(filepath.Join(rootDir, "host")); err != nil || string(got) != "host-content" {
			t.Fatalf("host content after refused rmdir = %q, %v", got, err)
		}
	})

	t.Run("empty root rmdir succeeds, vanishes and rebuilds locally", func(t *testing.T) {
		base := t.TempDir()
		rootDir := filepath.Join(base, "a")
		mustHostDir(t, rootDir)
		lay := literalRootLayout(t, []string{rootDir}, nil)
		root, remote := sourceRoot(t, lay)
		marker := filepath.Join(rootDir, "marker")
		daemonFile(t, remote, marker, []byte("remote-a"), 0o644)

		baseNode, _ := lookupNode(t, root, base)
		if _, _, errno := lookupChild(t, baseNode, "a"); errno != 0 {
			t.Fatalf("lookup a: %v", errno)
		}
		if errno := baseNode.Rmdir(context.Background(), "a"); errno != 0 {
			t.Fatalf("rmdir empty root errno=%v, want success", errno)
		}
		if _, err := os.Lstat(rootDir); !os.IsNotExist(err) {
			t.Fatalf("host root after rmdir: %v, want removed", err)
		}
		if _, _, errno := lookupChild(t, baseNode, "a"); errno != syscall.ENOENT {
			t.Fatalf("lookup deleted root errno=%v, want ENOENT", errno)
		}
		if listedNames(t, baseNode)["a"] {
			t.Fatal("parent listing still shows a deleted local root")
		}
		if got, err := os.ReadFile(remote.host(marker)); err != nil || string(got) != "remote-a" {
			t.Fatalf("remote marker after rmdir = %q, %v, want remote-a", got, err)
		}

		oldMask := syscall.Umask(0o022)
		defer syscall.Umask(oldMask)
		var out fuse.EntryOut
		if _, errno := baseNode.Mkdir(context.Background(), "a", 0o755, &out); errno != 0 {
			t.Fatalf("recreate root errno=%v, want success", errno)
		}
		info, err := os.Lstat(rootDir)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0o755 {
			t.Fatalf("recreated host root mode = %v, %v, want directory 0755", info, err)
		}
		rebuilt, _ := lookupNode(t, root, rootDir)
		requireBacking(t, rebuilt, rootDir, sourceHost, false)
		var childOut fuse.EntryOut
		created, fh, _, errno := rebuilt.Create(context.Background(), "local.txt", uint32(os.O_CREATE|os.O_WRONLY), 0o644, &childOut)
		if errno != 0 {
			t.Fatalf("create in rebuilt root: %v", errno)
		}
		if _, errno := created.Operations().(*Node).Write(context.Background(), fh, []byte("rebuilt"), 0); errno != 0 {
			t.Fatalf("write in rebuilt root: %v", errno)
		}
		fh.(*handle).Release(context.Background())
		if got, err := os.ReadFile(filepath.Join(rootDir, "local.txt")); err != nil || string(got) != "rebuilt" {
			t.Fatalf("rebuilt local content = %q, %v, want rebuilt", got, err)
		}
		if _, _, errno := lookupChild(t, rebuilt, "marker"); errno != syscall.ENOENT {
			t.Fatalf("lookup remote marker through rebuilt local root errno=%v, want ENOENT", errno)
		}
		if got, err := os.ReadFile(remote.host(marker)); err != nil || string(got) != "remote-a" {
			t.Fatalf("remote marker after rebuild = %q, %v, want remote-a", got, err)
		}
	})

	t.Run("empty root with remote exception rmdir is EROFS", func(t *testing.T) {
		base := t.TempDir()
		rootDir := filepath.Join(base, "a")
		mustHostDir(t, rootDir)
		skills := filepath.Join(rootDir, "skills")
		lay := literalRootLayout(t, []string{rootDir}, []string{skills})
		root, remote := sourceRoot(t, lay)
		marker := filepath.Join(skills, "marker")
		daemonFile(t, remote, marker, []byte("remote-skills"), 0o644)

		baseNode, _ := lookupNode(t, root, base)
		if _, _, errno := lookupChild(t, baseNode, "a"); errno != 0 {
			t.Fatalf("lookup a: %v", errno)
		}
		if errno := baseNode.Rmdir(context.Background(), "a"); errno != syscall.EROFS {
			t.Fatalf("rmdir root with boundary errno=%v, want EROFS", errno)
		}
		if info, err := os.Lstat(rootDir); err != nil || !info.IsDir() {
			t.Fatalf("host root after refused rmdir: %v, %v", info, err)
		}
		markerNode, _ := lookupNode(t, root, marker)
		if got := string(readNode(t, markerNode)); got != "remote-skills" {
			t.Fatalf("remote exception = %q, want remote-skills", got)
		}
	})
}

func TestLiteralRootRename__MovesBetweenLocalLiteralRoots(t *testing.T) {
	t.Run("missing target succeeds and source stays local", func(t *testing.T) {
		base := t.TempDir()
		sourceDir := filepath.Join(base, "a")
		targetPath := filepath.Join(base, "b")
		mustHostFile(t, filepath.Join(sourceDir, "host.txt"), "host-a", 0o644)
		lay := literalRootLayout(t, []string{sourceDir, targetPath}, nil)
		root, remote := sourceRoot(t, lay)
		marker := filepath.Join(sourceDir, "marker")
		daemonFile(t, remote, marker, []byte("remote-a"), 0o644)

		baseNode, _ := lookupNode(t, root, base)
		if errno := baseNode.Rename(context.Background(), "a", baseNode.EmbeddedInode(), "b", 0); errno != 0 {
			t.Fatalf("rename a to missing literal target errno=%v, want success", errno)
		}
		if _, err := os.Lstat(sourceDir); !os.IsNotExist(err) {
			t.Fatalf("source after rename: %v, want removed", err)
		}
		if got, err := os.ReadFile(filepath.Join(targetPath, "host.txt")); err != nil || string(got) != "host-a" {
			t.Fatalf("target content = %q, %v, want host-a", got, err)
		}
		if _, _, errno := lookupChild(t, baseNode, "a"); errno != syscall.ENOENT {
			t.Fatalf("old source path lookup errno=%v, want ENOENT", errno)
		}
		if got, err := os.ReadFile(remote.host(marker)); err != nil || string(got) != "remote-a" {
			t.Fatalf("remote same-name marker = %q, %v, want untouched", got, err)
		}
		targetNode, _ := lookupNode(t, root, targetPath)
		requireBacking(t, targetNode, targetPath, sourceHost, false)
		fileNode, _ := lookupNode(t, root, filepath.Join(targetPath, "host.txt"))
		if got := string(readNode(t, fileNode)); got != "host-a" {
			t.Fatalf("target read = %q, want host-a", got)
		}
	})

	t.Run("empty target directory is replaced", func(t *testing.T) {
		base := t.TempDir()
		sourceDir := filepath.Join(base, "a")
		targetPath := filepath.Join(base, "b")
		mustHostFile(t, filepath.Join(sourceDir, "host.txt"), "host-a", 0o644)
		mustHostDir(t, targetPath)
		lay := literalRootLayout(t, []string{sourceDir, targetPath}, nil)
		root, _ := sourceRoot(t, lay)

		baseNode, _ := lookupNode(t, root, base)
		if _, _, errno := lookupChild(t, baseNode, "a"); errno != 0 {
			t.Fatalf("lookup a: %v", errno)
		}
		if _, _, errno := lookupChild(t, baseNode, "b"); errno != 0 {
			t.Fatalf("lookup b: %v", errno)
		}
		if errno := baseNode.Rename(context.Background(), "a", baseNode.EmbeddedInode(), "b", 0); errno != 0 {
			t.Fatalf("rename a to empty literal target errno=%v, want success", errno)
		}
		if _, err := os.Lstat(sourceDir); !os.IsNotExist(err) {
			t.Fatalf("source after rename: %v, want removed", err)
		}
		if got, err := os.ReadFile(filepath.Join(targetPath, "host.txt")); err != nil || string(got) != "host-a" {
			t.Fatalf("target content = %q, %v, want host-a", got, err)
		}
		if _, _, errno := lookupChild(t, baseNode, "a"); errno != syscall.ENOENT {
			t.Fatalf("old source lookup errno=%v, want ENOENT", errno)
		}
		targetNode, _ := lookupNode(t, root, targetPath)
		requireBacking(t, targetNode, targetPath, sourceHost, false)
		fileNode, _ := lookupNode(t, root, filepath.Join(targetPath, "host.txt"))
		if got := string(readNode(t, fileNode)); got != "host-a" {
			t.Fatalf("target read = %q, want host-a", got)
		}
	})
}

func TestLiteralRootRename__BoundaryErrorsTakePrecedenceOverRename(t *testing.T) {
	t.Run("source descendant exception", func(t *testing.T) {
		base := t.TempDir()
		sourceDir := filepath.Join(base, "a")
		targetPath := filepath.Join(base, "b")
		mustHostFile(t, filepath.Join(sourceDir, "host.txt"), "host-a", 0o644)
		skills := filepath.Join(sourceDir, "skills")
		lay := literalRootLayout(t, []string{sourceDir, targetPath}, []string{skills})
		root, remote := sourceRoot(t, lay)
		marker := filepath.Join(skills, "marker")
		daemonFile(t, remote, marker, []byte("remote-skills"), 0o644)

		baseNode, _ := lookupNode(t, root, base)
		if _, _, errno := lookupChild(t, baseNode, "a"); errno != 0 {
			t.Fatalf("lookup a: %v", errno)
		}
		if errno := baseNode.Rename(context.Background(), "a", baseNode.EmbeddedInode(), "b", 0); errno != syscall.EROFS {
			t.Fatalf("rename with source boundary errno=%v, want EROFS", errno)
		}
		if got, err := os.ReadFile(filepath.Join(sourceDir, "host.txt")); err != nil || string(got) != "host-a" {
			t.Fatalf("source after EROFS = %q, %v, want untouched", got, err)
		}
		if _, err := os.Lstat(targetPath); !os.IsNotExist(err) {
			t.Fatalf("target after EROFS: %v, want absent", err)
		}
		markerNode, _ := lookupNode(t, root, marker)
		if got := string(readNode(t, markerNode)); got != "remote-skills" {
			t.Fatalf("remote exception = %q, want remote-skills", got)
		}

		without := literalRootLayout(t, []string{sourceDir, targetPath}, nil)
		resetRoot, _ := sourceRoot(t, without)
		resetBase, _ := lookupNode(t, resetRoot, base)
		if errno := resetBase.Rename(context.Background(), "a", resetBase.EmbeddedInode(), "b", 0); errno != 0 {
			t.Fatalf("rename without exception errno=%v, want success", errno)
		}
		if got, err := os.ReadFile(filepath.Join(targetPath, "host.txt")); err != nil || string(got) != "host-a" {
			t.Fatalf("target after removing exception = %q, %v, want host-a", got, err)
		}
	})

	t.Run("empty target descendant exception", func(t *testing.T) {
		base := t.TempDir()
		sourceDir := filepath.Join(base, "a")
		targetPath := filepath.Join(base, "b")
		mustHostFile(t, filepath.Join(sourceDir, "host.txt"), "host-a", 0o644)
		mustHostDir(t, targetPath)
		skills := filepath.Join(targetPath, "skills")
		lay := literalRootLayout(t, []string{sourceDir, targetPath}, []string{skills})
		root, remote := sourceRoot(t, lay)
		marker := filepath.Join(skills, "marker")
		daemonFile(t, remote, marker, []byte("remote-skills"), 0o644)

		baseNode, _ := lookupNode(t, root, base)
		if _, _, errno := lookupChild(t, baseNode, "a"); errno != 0 {
			t.Fatalf("lookup a: %v", errno)
		}
		if _, _, errno := lookupChild(t, baseNode, "b"); errno != 0 {
			t.Fatalf("lookup b: %v", errno)
		}
		if errno := baseNode.Rename(context.Background(), "a", baseNode.EmbeddedInode(), "b", 0); errno != syscall.EROFS {
			t.Fatalf("rename with target boundary errno=%v, want EROFS", errno)
		}
		if got, err := os.ReadFile(filepath.Join(sourceDir, "host.txt")); err != nil || string(got) != "host-a" {
			t.Fatalf("source after EROFS = %q, %v, want untouched", got, err)
		}
		if entries, err := os.ReadDir(targetPath); err != nil || len(entries) != 0 {
			t.Fatalf("target directory after EROFS = %v, %v, want empty", entries, err)
		}
		markerNode, _ := lookupNode(t, root, marker)
		if got := string(readNode(t, markerNode)); got != "remote-skills" {
			t.Fatalf("remote exception = %q, want remote-skills", got)
		}

		without := literalRootLayout(t, []string{sourceDir, targetPath}, nil)
		resetRoot, _ := sourceRoot(t, without)
		resetBase, _ := lookupNode(t, resetRoot, base)
		if errno := resetBase.Rename(context.Background(), "a", resetBase.EmbeddedInode(), "b", 0); errno != 0 {
			t.Fatalf("rename without exception errno=%v, want success", errno)
		}
		if got, err := os.ReadFile(filepath.Join(targetPath, "host.txt")); err != nil || string(got) != "host-a" {
			t.Fatalf("target after removing exception = %q, %v, want host-a", got, err)
		}
	})
}

func TestLiteralRootRename__RejectsUndeclaredRemoteAndCrossBackingTargets(t *testing.T) {
	for _, withException := range []bool{false, true} {
		name := "without source exception"
		if withException {
			name = "with source exception"
		}
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			sourceDir := filepath.Join(base, "a")
			mustHostFile(t, filepath.Join(sourceDir, "host.txt"), "host-a", 0o644)
			var excludes []string
			if withException {
				excludes = []string{filepath.Join(sourceDir, "skills")}
			}
			lay := literalRootLayout(t, []string{sourceDir}, excludes)
			root, remote := sourceRoot(t, lay)
			marker := filepath.Join(sourceDir, "marker")
			daemonFile(t, remote, marker, []byte("remote-a"), 0o644)
			remoteWorkspace := filepath.Join(base, "remote-ws")
			daemonFile(t, remote, filepath.Join(remoteWorkspace, "marker"), []byte("remote-ws"), 0o644)
			if withException {
				daemonFile(t, remote, filepath.Join(sourceDir, "skills", "marker"), []byte("remote-skills"), 0o644)
			}

			baseNode, _ := lookupNode(t, root, base)
			if _, _, errno := lookupChild(t, baseNode, "a"); errno != 0 {
				t.Fatalf("lookup a: %v", errno)
			}
			if errno := baseNode.Rename(context.Background(), "a", baseNode.EmbeddedInode(), "c", 0); errno != syscall.EXDEV {
				t.Fatalf("rename to undeclared sibling errno=%v, want EXDEV", errno)
			}
			remoteNode, _ := lookupNode(t, root, remoteWorkspace)
			if errno := baseNode.Rename(context.Background(), "a", remoteNode.EmbeddedInode(), "moved", 0); errno != syscall.EXDEV {
				t.Fatalf("rename to remote workspace errno=%v, want EXDEV", errno)
			}
			if got, err := os.ReadFile(filepath.Join(sourceDir, "host.txt")); err != nil || string(got) != "host-a" {
				t.Fatalf("source after EXDEV = %q, %v, want untouched", got, err)
			}
			if _, err := os.Lstat(filepath.Join(base, "c")); !os.IsNotExist(err) {
				t.Fatalf("undeclared sibling target after EXDEV: %v, want absent", err)
			}
			if _, err := os.Lstat(remote.host(filepath.Join(remoteWorkspace, "moved"))); !os.IsNotExist(err) {
				t.Fatalf("remote target after EXDEV: %v, want absent", err)
			}
			if got, err := os.ReadFile(remote.host(marker)); err != nil || string(got) != "remote-a" {
				t.Fatalf("remote same-name marker = %q, %v, want untouched", got, err)
			}
			if withException {
				if got, err := os.ReadFile(remote.host(filepath.Join(sourceDir, "skills", "marker"))); err != nil || string(got) != "remote-skills" {
					t.Fatalf("remote exception = %q, %v, want untouched", got, err)
				}
			}
		})
	}

	t.Run("glob-selected target is EXDEV", func(t *testing.T) {
		base := t.TempDir()
		sourceDir := filepath.Join(base, "a")
		mustHostFile(t, filepath.Join(sourceDir, "host.txt"), "host-a", 0o644)
		globDir := filepath.Join(base, "g")
		globTarget := filepath.Join(globDir, "b")
		mustHostDir(t, globTarget)
		lay := literalRootLayout(t, []string{sourceDir, filepath.Join(globDir, "*")}, nil)
		root, _ := sourceRoot(t, lay)

		baseNode, _ := lookupNode(t, root, base)
		if _, _, errno := lookupChild(t, baseNode, "a"); errno != 0 {
			t.Fatalf("lookup a: %v", errno)
		}
		globNode, _ := lookupNode(t, root, globDir)
		if errno := baseNode.Rename(context.Background(), "a", globNode.EmbeddedInode(), "b", 0); errno != syscall.EXDEV {
			t.Fatalf("rename to glob-selected target errno=%v, want EXDEV", errno)
		}
		if _, err := os.Lstat(sourceDir); err != nil {
			t.Fatalf("source after refused rename: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(sourceDir, "host.txt")); err != nil {
			t.Fatalf("source content after refused rename: %v", err)
		}
	})

	t.Run("cross-backing target is EXDEV", func(t *testing.T) {
		shmBase, err := os.MkdirTemp("/dev/shm", "rsbx-ac4e-")
		if err != nil {
			t.Skipf("no separate backing available: %v", err)
		}
		t.Cleanup(func() { os.RemoveAll(shmBase) })
		base := t.TempDir()
		sourceDir := filepath.Join(base, "a")
		mustHostFile(t, filepath.Join(sourceDir, "host.txt"), "host-a", 0o644)
		targetPath := filepath.Join(shmBase, "b")
		lay := literalRootLayout(t, []string{sourceDir, targetPath}, nil)
		root, _ := sourceRoot(t, lay)

		baseNode, _ := lookupNode(t, root, base)
		shmNode, _ := lookupNode(t, root, shmBase)
		if _, _, errno := lookupChild(t, baseNode, "a"); errno != 0 {
			t.Fatalf("lookup a: %v", errno)
		}
		if errno := baseNode.Rename(context.Background(), "a", shmNode.EmbeddedInode(), "b", 0); errno != syscall.EXDEV {
			t.Fatalf("cross-backing rename errno=%v, want EXDEV", errno)
		}
		if got, err := os.ReadFile(filepath.Join(sourceDir, "host.txt")); err != nil || string(got) != "host-a" {
			t.Fatalf("source after EXDEV = %q, %v, want untouched", got, err)
		}
		if _, err := os.Lstat(targetPath); !os.IsNotExist(err) {
			t.Fatalf("cross-backing target after EXDEV: %v, want absent", err)
		}
	})
}
