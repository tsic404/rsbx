//go:build linux

package fsremote

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"rsbx/internal/proto"
)

func TestFxStatfs__ReportsHostFilesystemAndDistinctErrors(t *testing.T) {
	s, root := newServer(t)
	path := filepath.Join(root, "sub")
	resp := s.Handle(&proto.FxReq{ID: 1, Op: proto.FxStatfs, Path: path})
	if resp.Kind != proto.KStatfs || resp.Errno != 0 {
		t.Fatalf("statfs %s: kind=%d errno=%d err=%q", path, resp.Kind, resp.Errno, resp.Err)
	}
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		t.Fatal(err)
	}
	want := proto.Statfs{
		Bsize:   uint32(st.Bsize),
		Frsize:  uint32(st.Frsize),
		Blocks:  st.Blocks,
		Bfree:   st.Bfree,
		Bavail:  st.Bavail,
		Files:   st.Files,
		Ffree:   st.Ffree,
		Namelen: uint32(st.Namelen),
	}
	if resp.Statfs != want {
		t.Fatalf("statfs fields = %+v, want %+v", resp.Statfs, want)
	}

	missing := s.Handle(&proto.FxReq{ID: 2, Op: proto.FxStatfs, Path: filepath.Join(root, "missing")})
	if missing.Kind != proto.KErr || missing.Errno != uint32(syscall.ENOENT) {
		t.Fatalf("missing path: kind=%d errno=%d err=%q, want ENOENT", missing.Kind, missing.Errno, missing.Err)
	}

	if os.Geteuid() == 0 {
		return
	}
	locked := filepath.Join(root, "locked")
	if err := os.MkdirAll(filepath.Join(locked, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	denied := s.Handle(&proto.FxReq{ID: 3, Op: proto.FxStatfs, Path: filepath.Join(locked, "child")})
	if denied.Kind != proto.KErr || denied.Errno != uint32(syscall.EACCES) {
		t.Fatalf("denied path: kind=%d errno=%d err=%q, want EACCES", denied.Kind, denied.Errno, denied.Err)
	}
}
