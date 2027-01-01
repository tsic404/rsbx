//go:build linux

package fsremote

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"rsbx/internal/proto"
)

func validateStatfsAgainstHost(got, host proto.Statfs) error {
	if got.Bsize != host.Bsize || got.Frsize != host.Frsize || got.Blocks != host.Blocks ||
		got.Files != host.Files || got.Namelen != host.Namelen {
		return fmt.Errorf("geometry = %+v, host %+v", got, host)
	}
	if got.Bavail > got.Bfree || got.Bfree > got.Blocks || got.Ffree > got.Files {
		return fmt.Errorf("free counters out of range: %+v", got)
	}
	// When both snapshots have unreserved free blocks, allocations and releases
	// move Bfree and Bavail together, so their difference (reserved blocks) must
	// stay exact even when the live counter values have drifted.
	if host.Bavail > 0 && got.Bavail > 0 {
		gotReserved := got.Bfree - got.Bavail
		hostReserved := host.Bfree - host.Bavail
		if gotReserved != hostReserved {
			return fmt.Errorf("Bfree-Bavail = %d, host %d", gotReserved, hostReserved)
		}
	}
	for _, counter := range []struct {
		name      string
		got, host uint64
		total     uint64
	}{
		{"Bfree", got.Bfree, host.Bfree, got.Blocks},
		{"Bavail", got.Bavail, host.Bavail, got.Blocks},
		{"Ffree", got.Ffree, host.Ffree, got.Files},
	} {
		slack := counter.total / 1000
		if slack < 64 {
			slack = 64
		}
		var diff uint64
		if counter.got > counter.host {
			diff = counter.got - counter.host
		} else {
			diff = counter.host - counter.got
		}
		if diff > slack {
			return fmt.Errorf("%s = %d, host %d differs by %d (allowed %d)", counter.name, counter.got, counter.host, diff, slack)
		}
	}
	return nil
}

func TestValidateStatfsAgainstHost__AllowsDriftAndRejectsCopiedBavail(t *testing.T) {
	host := proto.Statfs{
		Bsize: 4096, Frsize: 4096, Blocks: 37815964,
		Bfree: 21894957, Bavail: 21890861,
		Files: 1048576, Ffree: 990601, Namelen: 255,
	}
	drifted := host
	drifted.Bfree -= 4096
	drifted.Bavail -= 4096
	drifted.Ffree--
	if err := validateStatfsAgainstHost(drifted, host); err != nil {
		t.Fatalf("sampling drift rejected: %v", err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*proto.Statfs)
	}{
		{"Bfree copied into Bavail", func(got *proto.Statfs) { got.Bavail = got.Bfree }},
		{"Bavail copied into Bfree", func(got *proto.Statfs) { got.Bfree = got.Bavail }},
		{"Files copied into Ffree", func(got *proto.Statfs) { got.Ffree = got.Files }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := host
			tc.mutate(&got)
			if err := validateStatfsAgainstHost(got, host); err == nil {
				t.Fatalf("%+v accepted against host %+v", got, host)
			}
		})
	}
}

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
	// The server and this test sample the live host filesystem at different
	// instants: geometry is fixed, while free counters move whenever another
	// process allocates or releases a block or inode.
	if err := validateStatfsAgainstHost(resp.Statfs, want); err != nil {
		t.Fatalf("statfs %s: %v", path, err)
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
