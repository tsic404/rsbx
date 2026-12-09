package workspace

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"rsbx/internal/paths"
	"rsbx/internal/proto"
)

// covTreeFS is an in-memory daemon filesystem that answers the workspace
// protocol. It records every request so a test can assert what was written and
// in which order; fail injects a daemon-side failure for one call.
type covTreeFS struct {
	dirs    map[string]bool
	files   map[string][]byte
	modes   map[string]uint32
	links   map[string]string
	handles map[uint64]string
	next    uint64
	calls   []*proto.FxReq
	fail    func(*proto.FxReq) error
}

func newCovTreeFS() *covTreeFS {
	return &covTreeFS{
		dirs: map[string]bool{"/": true}, files: map[string][]byte{},
		modes: map[string]uint32{}, links: map[string]string{}, handles: map[uint64]string{},
	}
}

func (f *covTreeFS) Do(r *proto.FxReq) (*proto.FxResp, error) {
	f.calls = append(f.calls, r)
	if f.fail != nil {
		if err := f.fail(r); err != nil {
			return nil, err
		}
	}
	switch r.Op {
	case proto.FxMkdir:
		if _, ok := f.files[r.Path]; ok {
			return nil, syscall.EEXIST
		}
		if _, ok := f.links[r.Path]; ok {
			return nil, syscall.EEXIST
		}
		if f.dirs[r.Path] {
			return nil, syscall.EEXIST
		}
		f.dirs[r.Path] = true
		f.modes[r.Path] = r.Mode
		return &proto.FxResp{Kind: proto.KOk}, nil
	case proto.FxStat:
		if f.dirs[r.Path] {
			return &proto.FxResp{Kind: proto.KStat, Attr: proto.Attr{Mode: syscall.S_IFDIR | 0o755}}, nil
		}
		if _, ok := f.links[r.Path]; ok {
			return &proto.FxResp{Kind: proto.KStat, Attr: proto.Attr{Mode: syscall.S_IFLNK | 0o777}}, nil
		}
		if data, ok := f.files[r.Path]; ok {
			return &proto.FxResp{Kind: proto.KStat, Attr: proto.Attr{Mode: syscall.S_IFREG | f.modes[r.Path], Size: uint64(len(data))}}, nil
		}
		return nil, syscall.ENOENT
	case proto.FxChmod:
		if _, ok := f.files[r.Path]; !ok {
			if !f.dirs[r.Path] {
				return nil, syscall.ENOENT
			}
		}
		mode, err := strconv.ParseUint(r.Arg, 8, 32)
		if err != nil {
			return nil, err
		}
		f.modes[r.Path] = uint32(mode)
		return &proto.FxResp{Kind: proto.KOk}, nil
	case proto.FxOpen:
		if f.dirs[r.Path] {
			return nil, syscall.EISDIR
		}
		if _, ok := f.links[r.Path]; ok {
			return nil, syscall.ELOOP
		}
		f.files[r.Path] = []byte{}
		f.modes[r.Path] = r.Mode
		f.handles[f.next] = r.Path
		handle := f.next
		f.next++
		return &proto.FxResp{Kind: proto.KHandle, Handle: handle}, nil
	case proto.FxPwrite:
		path, ok := f.handles[r.Handle]
		if !ok {
			return nil, syscall.EBADF
		}
		data := f.files[path]
		end := int(r.Offset) + len(r.Data)
		if end > len(data) {
			data = append(data, make([]byte, end-len(data))...)
		}
		copy(data[int(r.Offset):], r.Data)
		f.files[path] = data
		return &proto.FxResp{Kind: proto.KOk, Count: uint32(len(r.Data))}, nil
	case proto.FxFstat:
		path, ok := f.handles[r.Handle]
		if !ok {
			return nil, syscall.EBADF
		}
		return &proto.FxResp{Kind: proto.KStat, Attr: proto.Attr{Mode: syscall.S_IFREG | f.modes[path], Size: uint64(len(f.files[path]))}}, nil
	case proto.FxFchmod:
		path, ok := f.handles[r.Handle]
		if !ok {
			return nil, syscall.EBADF
		}
		f.modes[path] = r.Mode
		return &proto.FxResp{Kind: proto.KOk}, nil
	case proto.FxClose:
		delete(f.handles, r.Handle)
		return &proto.FxResp{Kind: proto.KOk}, nil
	case proto.FxUnlink:
		if f.dirs[r.Path] {
			return nil, syscall.EISDIR
		}
		delete(f.files, r.Path)
		delete(f.links, r.Path)
		return &proto.FxResp{Kind: proto.KOk}, nil
	case proto.FxSymlink:
		if _, ok := f.files[r.Path]; ok {
			return nil, syscall.EEXIST
		}
		if _, ok := f.links[r.Path]; ok {
			return nil, syscall.EEXIST
		}
		f.links[r.Path] = r.Arg
		return &proto.FxResp{Kind: proto.KOk}, nil
	}
	return nil, fmt.Errorf("covTreeFS: unhandled op %d", r.Op)
}

// covScriptFS answers exactly the calls a single error-path test expects. It is
// used where the response shape, not the tree content, is what matters.
type covScriptFS struct {
	calls   []*proto.FxReq
	respond func(*proto.FxReq) (*proto.FxResp, error)
}

func (f *covScriptFS) Do(r *proto.FxReq) (*proto.FxResp, error) {
	f.calls = append(f.calls, r)
	return f.respond(r)
}

func covOps(fs interface {
	Do(*proto.FxReq) (*proto.FxResp, error)
}) []byte {
	var ops []byte
	switch f := fs.(type) {
	case *covTreeFS:
		for _, r := range f.calls {
			ops = append(ops, r.Op)
		}
	case *covScriptFS:
		for _, r := range f.calls {
			ops = append(ops, r.Op)
		}
	}
	return ops
}

func covHasOp(fs interface {
	Do(*proto.FxReq) (*proto.FxResp, error)
}, op byte) bool {
	for _, got := range covOps(fs) {
		if got == op {
			return true
		}
	}
	return false
}

func covFirstOp(fs interface {
	Do(*proto.FxReq) (*proto.FxResp, error)
}, op byte) int {
	for i, got := range covOps(fs) {
		if got == op {
			return i
		}
	}
	return -1
}

// The seeded tree is the only content the session starts with: every file,
// directory mode and link text has to arrive exactly once, under the workspace
// and nowhere else.
func TestWriteSeedIntoServedTree__CopiesContentModesAndLinks(t *testing.T) {
	seed := t.TempDir()
	if err := os.WriteFile(filepath.Join(seed, "run.sh"), []byte("#!/bin/sh\n"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(seed, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seed, "sub", "a.txt"), []byte("task\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	// The mode of a seeded directory is a final state, so it is applied only
	// after the content that lives inside it exists on this machine.
	if err := os.Chmod(filepath.Join(seed, "sub"), 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(seed, "sub"), 0o755) })
	if err := os.Symlink("run.sh", filepath.Join(seed, "current")); err != nil {
		t.Fatal(err)
	}

	fs := newCovTreeFS()
	const ws = "/srv/rsbx/tasks/t1"
	if err := writeSeed(fs, Spec{Path: ws, Seed: seed}); err != nil {
		t.Fatalf("write seed: %v", err)
	}
	if got := string(fs.files[filepath.Join(ws, "run.sh")]); got != "#!/bin/sh\n" {
		t.Errorf("run.sh = %q", got)
	}
	if got := fs.modes[filepath.Join(ws, "run.sh")]; got != 0o750 {
		t.Errorf("run.sh mode = %o, want 750", got)
	}
	if got := string(fs.files[filepath.Join(ws, "sub", "a.txt")]); got != "task\n" {
		t.Errorf("a.txt = %q", got)
	}
	if got := fs.modes[filepath.Join(ws, "sub")]; got != 0o555 {
		t.Errorf("sub mode = %o, want the seed's 555", got)
	}
	if got := fs.links[filepath.Join(ws, "current")]; got != "run.sh" {
		t.Errorf("link = %q", got)
	}
	for _, r := range fs.calls {
		if r.Path != "" && !within(r.Path, ws) {
			t.Errorf("initialization touched %q outside the workspace", r.Path)
		}
	}
}

// A rerun over a destination that already holds a read-only file must make it
// writable through the daemon before opening it, or the seed could never be
// refreshed.
func TestWriteFileExistingReadOnlyFile__ChmodsBeforeOpening(t *testing.T) {
	local := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(local, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := newCovTreeFS()
	remote := "/ws/f"
	fs.files[remote] = []byte("old")
	fs.modes[remote] = 0o444
	if err := writeFile(fs, local, remote, 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	chmodAt, openAt := covFirstOp(fs, proto.FxChmod), covFirstOp(fs, proto.FxOpen)
	if chmodAt < 0 || openAt < 0 || chmodAt > openAt {
		t.Fatalf("ops = %v, want the chmod before the open", covOps(fs))
	}
	var chmod *proto.FxReq
	for _, r := range fs.calls {
		if r.Op == proto.FxChmod {
			chmod = r
		}
	}
	if chmod == nil || chmod.Arg != "600" {
		t.Fatalf("chmod = %+v, want mode 600", chmod)
	}
	if got := string(fs.files[remote]); got != "new" || fs.modes[remote] != 0o600 {
		t.Fatalf("stored %q mode %o", got, fs.modes[remote])
	}
}

// A link at the destination is replaced, never written through: the bytes
// belong to the workspace, not to whatever the link names.
func TestWriteFileExistingSymlink__UnlinksInsteadOfWritingThrough(t *testing.T) {
	local := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(local, []byte("owned"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := newCovTreeFS()
	remote := "/ws/f"
	fs.links[remote] = "/etc/passwd"
	if err := writeFile(fs, local, remote, 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if _, ok := fs.links[remote]; ok {
		t.Fatal("destination link survived")
	}
	if got := string(fs.files[remote]); got != "owned" {
		t.Fatalf("stored %q", got)
	}
	unlinkAt, openAt := covFirstOp(fs, proto.FxUnlink), covFirstOp(fs, proto.FxOpen)
	if unlinkAt < 0 || openAt < 0 || unlinkAt > openAt {
		t.Fatalf("ops = %v, want the unlink before the open", covOps(fs))
	}
}

// A non-file occupant is a conflict for the caller to resolve; deleting it
// would discard whatever the agent put there.
func TestWriteFileExistingDirectory__RefusesWithoutTouchingIt(t *testing.T) {
	local := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(local, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := newCovTreeFS()
	fs.dirs["/ws/f"] = true
	err := writeFile(fs, local, "/ws/f", 0o644)
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("error = %v", err)
	}
	if covHasOp(fs, proto.FxOpen) || covHasOp(fs, proto.FxUnlink) {
		t.Fatalf("ops = %v, want the occupant left alone", covOps(fs))
	}
}

// A stat failure that is not "missing" is a real transport error; carrying on
// as if the destination were free would overwrite content blindly.
func TestWriteFileStatFailure__PropagatesError(t *testing.T) {
	local := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(local, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := newCovTreeFS()
	fs.fail = func(r *proto.FxReq) error {
		if r.Op == proto.FxStat {
			return syscall.EIO
		}
		return nil
	}
	if err := writeFile(fs, local, "/ws/f", 0o644); !errors.Is(err, syscall.EIO) {
		t.Fatalf("error = %v, want EIO", err)
	}
	if covHasOp(fs, proto.FxOpen) {
		t.Fatal("write proceeded after the stat failed")
	}
}

// An open that answers without a descriptor cannot be written through; the
// bytes would be dropped with no error at the call site.
func TestWriteFileOpenWithoutHandle__Refuses(t *testing.T) {
	local := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(local, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		switch r.Op {
		case proto.FxStat:
			return nil, syscall.ENOENT
		case proto.FxOpen:
			return &proto.FxResp{Kind: proto.KOk}, nil
		}
		return nil, fmt.Errorf("unexpected op %d", r.Op)
	}}
	err := writeFile(fs, local, "/ws/f", 0o644)
	if err == nil || !strings.Contains(err.Error(), "no descriptor") {
		t.Fatalf("error = %v", err)
	}
}

// A short pwrite is a failed transfer: the daemon did not accept every byte,
// and the handle has to be closed before the error is reported.
func TestWriteFileShortWrite__ReportsAcceptedBytesAndCloses(t *testing.T) {
	local := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(local, []byte("abcde"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		switch r.Op {
		case proto.FxStat:
			return nil, syscall.ENOENT
		case proto.FxOpen:
			return &proto.FxResp{Kind: proto.KHandle, Handle: 1}, nil
		case proto.FxPwrite:
			return &proto.FxResp{Kind: proto.KOk, Count: uint32(len(r.Data)) - 1}, nil
		case proto.FxClose:
			return &proto.FxResp{Kind: proto.KOk}, nil
		}
		return nil, fmt.Errorf("unexpected op %d", r.Op)
	}}
	err := writeFile(fs, local, "/ws/f", 0o644)
	if err == nil || !strings.Contains(err.Error(), "accepted 4 of 5 bytes") {
		t.Fatalf("error = %v", err)
	}
	if !covHasOp(fs, proto.FxClose) {
		t.Fatal("handle left open after a short write")
	}
}

// The descriptor's size is the daemon's answer about what it stored; a
// deletion or a sparse write must not be reported as a complete file.
func TestWriteFileStoredSizeMismatch__ReportsStoredBytes(t *testing.T) {
	local := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(local, []byte("abcde"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		switch r.Op {
		case proto.FxStat:
			return nil, syscall.ENOENT
		case proto.FxOpen:
			return &proto.FxResp{Kind: proto.KHandle, Handle: 1}, nil
		case proto.FxPwrite:
			return &proto.FxResp{Kind: proto.KOk, Count: uint32(len(r.Data))}, nil
		case proto.FxFstat:
			return &proto.FxResp{Kind: proto.KStat, Attr: proto.Attr{Size: 4}}, nil
		case proto.FxClose:
			return &proto.FxResp{Kind: proto.KOk}, nil
		}
		return nil, fmt.Errorf("unexpected op %d", r.Op)
	}}
	err := writeFile(fs, local, "/ws/f", 0o644)
	if err == nil || !strings.Contains(err.Error(), "stored 4 of 5 bytes") {
		t.Fatalf("error = %v", err)
	}
	if !covHasOp(fs, proto.FxClose) {
		t.Fatal("handle left open after a size mismatch")
	}
}

// Every failure inside the transfer closes the descriptor and returns the
// daemon's error; a leaked handle would keep the inode pinned.
func TestWriteFileTransferFailures__CloseHandleAndReturnError(t *testing.T) {
	cases := []struct {
		name    string
		respond func(*proto.FxReq) (*proto.FxResp, error)
		want    error
	}{
		{"pwrite", func(r *proto.FxReq) (*proto.FxResp, error) {
			switch r.Op {
			case proto.FxStat:
				return nil, syscall.ENOENT
			case proto.FxOpen:
				return &proto.FxResp{Kind: proto.KHandle, Handle: 1}, nil
			case proto.FxPwrite:
				return nil, syscall.ENOSPC
			}
			return nil, errCovUnexpected(r)
		}, syscall.ENOSPC},
		{"fstat", func(r *proto.FxReq) (*proto.FxResp, error) {
			switch r.Op {
			case proto.FxStat:
				return nil, syscall.ENOENT
			case proto.FxOpen:
				return &proto.FxResp{Kind: proto.KHandle, Handle: 1}, nil
			case proto.FxPwrite:
				return &proto.FxResp{Kind: proto.KOk, Count: uint32(len(r.Data))}, nil
			case proto.FxFstat:
				return nil, syscall.EIO
			}
			return nil, errCovUnexpected(r)
		}, syscall.EIO},
		{"fchmod", func(r *proto.FxReq) (*proto.FxResp, error) {
			switch r.Op {
			case proto.FxStat:
				return nil, syscall.ENOENT
			case proto.FxOpen:
				return &proto.FxResp{Kind: proto.KHandle, Handle: 1}, nil
			case proto.FxPwrite:
				return &proto.FxResp{Kind: proto.KOk, Count: uint32(len(r.Data))}, nil
			case proto.FxFstat:
				return &proto.FxResp{Kind: proto.KStat, Attr: proto.Attr{Size: 4}}, nil
			case proto.FxFchmod:
				return nil, syscall.EPERM
			}
			return nil, errCovUnexpected(r)
		}, syscall.EPERM},
		{"close", func(r *proto.FxReq) (*proto.FxResp, error) {
			switch r.Op {
			case proto.FxStat:
				return nil, syscall.ENOENT
			case proto.FxOpen:
				return &proto.FxResp{Kind: proto.KHandle, Handle: 1}, nil
			case proto.FxPwrite:
				return &proto.FxResp{Kind: proto.KOk, Count: uint32(len(r.Data))}, nil
			case proto.FxFstat:
				return &proto.FxResp{Kind: proto.KStat, Attr: proto.Attr{Size: 4}}, nil
			case proto.FxFchmod:
				return &proto.FxResp{Kind: proto.KOk}, nil
			case proto.FxClose:
				return nil, syscall.EIO
			}
			return nil, errCovUnexpected(r)
		}, syscall.EIO},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			local := filepath.Join(t.TempDir(), "f")
			if err := os.WriteFile(local, []byte("data"), 0o644); err != nil {
				t.Fatal(err)
			}
			fs := &covScriptFS{respond: c.respond}
			if err := writeFile(fs, local, "/ws/f", 0o644); !errors.Is(err, c.want) {
				t.Fatalf("error = %v, want %v", err, c.want)
			}
			if c.name != "close" && !covHasOp(fs, proto.FxClose) {
				t.Fatalf("ops = %v, want the handle closed", covOps(fs))
			}
		})
	}
}

func errCovUnexpected(r *proto.FxReq) error {
	return fmt.Errorf("unexpected op %d", r.Op)
}

// A file that appears as a link between the stat and the open makes the
// no-follow open fail; the name is replaced and the open retried so the
// workspace keeps its own bytes.
func TestWriteFileOpenELOOP__UnlinksAndRetries(t *testing.T) {
	local := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(local, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := newCovTreeFS()
	opens := 0
	fs.fail = func(r *proto.FxReq) error {
		if r.Op == proto.FxOpen {
			opens++
			if opens == 1 {
				return syscall.ELOOP
			}
		}
		return nil
	}
	if err := writeFile(fs, local, "/ws/f", 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if opens != 2 || !covHasOp(fs, proto.FxUnlink) || string(fs.files["/ws/f"]) != "payload" {
		t.Fatalf("opens = %d, ops = %v, content %q", opens, covOps(fs), fs.files["/ws/f"])
	}
}

// A failed unlink after ELOOP is reported: retrying the open would fail the
// same way and hide the real cause.
func TestWriteFileOpenELOOPUnlinkFails__ReturnsUnlinkError(t *testing.T) {
	local := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(local, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		switch r.Op {
		case proto.FxStat:
			return nil, syscall.ENOENT
		case proto.FxOpen:
			return nil, syscall.ELOOP
		case proto.FxUnlink:
			return nil, syscall.EPERM
		}
		return nil, errCovUnexpected(r)
	}}
	if err := writeFile(fs, local, "/ws/f", 0o644); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("error = %v, want EPERM", err)
	}
}

func TestWriteFileMissingLocalFile__ReturnsSourceError(t *testing.T) {
	fs := newCovTreeFS()
	err := writeFile(fs, filepath.Join(t.TempDir(), "absent"), "/ws/f", 0o644)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("error = %v, want a missing-source error", err)
	}
	if len(fs.calls) != 0 {
		t.Fatalf("daemon was asked to write a file that could not be read: %v", covOps(fs))
	}
}

// A seed root that cannot be resolved is reported before anything reaches the
// daemon.
func TestWriteSeedUnresolvableRoot__ReturnsError(t *testing.T) {
	fs := newCovTreeFS()
	err := writeSeed(fs, Spec{Path: "/ws", Seed: filepath.Join(t.TempDir(), "absent")})
	if err == nil || !strings.Contains(err.Error(), "workspace seed") {
		t.Fatalf("error = %v", err)
	}
	if len(fs.calls) != 0 {
		t.Fatal("daemon was contacted for an unresolvable seed")
	}
}

// Each initialization step names the entry it failed on; a generic error would
// leave a half-written workspace with no clue which seed entry broke.
func TestWriteSeedFailures__NameTheFailingStep(t *testing.T) {
	makeSeed := func(t *testing.T) string {
		t.Helper()
		seed := t.TempDir()
		if err := os.Mkdir(filepath.Join(seed, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(seed, "file"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("file", filepath.Join(seed, "link")); err != nil {
			t.Fatal(err)
		}
		return seed
	}
	cases := []struct {
		name    string
		fail    func(*proto.FxReq) error
		wantErr error
		mention string
	}{
		{
			name: "workspace mkdir",
			fail: func(r *proto.FxReq) error {
				if r.Op == proto.FxMkdir && r.Path == "/ws" {
					return syscall.EACCES
				}
				return nil
			},
			wantErr: syscall.EACCES, mention: "initialize workspace /ws",
		},
		{
			name: "subdirectory mkdir",
			fail: func(r *proto.FxReq) error {
				if r.Op == proto.FxMkdir && r.Path == "/ws/sub" {
					return syscall.ENOSPC
				}
				return nil
			},
			wantErr: syscall.ENOSPC, mention: "initialize /ws/sub",
		},
		{
			name: "directory make-writable",
			fail: func(r *proto.FxReq) error {
				if r.Op == proto.FxChmod && r.Path == "/ws/sub" {
					return syscall.EROFS
				}
				return nil
			},
			wantErr: syscall.EROFS, mention: "make writable",
		},
		{
			name: "file open",
			fail: func(r *proto.FxReq) error {
				if r.Op == proto.FxOpen && r.Path == "/ws/file" {
					return syscall.EIO
				}
				return nil
			},
			wantErr: syscall.EIO, mention: "initialize /ws/file",
		},
		{
			name: "symlink",
			fail: func(r *proto.FxReq) error {
				if r.Op == proto.FxSymlink {
					return syscall.EPERM
				}
				return nil
			},
			wantErr: syscall.EPERM, mention: "initialize /ws/link",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := newCovTreeFS()
			fs.fail = c.fail
			err := writeSeed(fs, Spec{Path: "/ws", Seed: makeSeed(t)})
			if !errors.Is(err, c.wantErr) {
				t.Fatalf("error = %v, want %v", err, c.wantErr)
			}
			if !strings.Contains(err.Error(), c.mention) {
				t.Errorf("error = %v, want it to name %q", err, c.mention)
			}
		})
	}
}

// The seed's own mode is applied after its children, so the final mode call is
// where a refusal surfaces; a failure there must not be reported as success.
func TestWriteSeedFinalDirectoryModeFailure__NamesEntry(t *testing.T) {
	seed := t.TempDir()
	if err := os.Mkdir(filepath.Join(seed, "sub"), 0o555); err != nil {
		t.Fatal(err)
	}
	fs := newCovTreeFS()
	fs.fail = func(r *proto.FxReq) error {
		if r.Op == proto.FxChmod && r.Arg == "555" {
			return syscall.EPERM
		}
		return nil
	}
	err := writeSeed(fs, Spec{Path: "/ws", Seed: seed})
	if !errors.Is(err, syscall.EPERM) || !strings.Contains(err.Error(), "set mode") {
		t.Fatalf("error = %v, want the final mode failure", err)
	}
}

// Special files cannot become workspace material: a socket or device node
// cannot be recreated through the daemon channel and must not be attempted.
func TestWriteSeedSpecialFile__Refuses(t *testing.T) {
	seed := t.TempDir()
	fifo := filepath.Join(seed, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	fs := newCovTreeFS()
	err := writeSeed(fs, Spec{Path: "/ws", Seed: seed})
	if err == nil || !strings.Contains(err.Error(), "only files, directories and symlinks") {
		t.Fatalf("error = %v", err)
	}
}

// checkRealParents is the enforcement point for "nothing is created through a
// link". Its answers are pinned directly so the rule holds regardless of the
// walk order that normally supplies the parent directories.
func TestCheckRealParents__RefusesLinksAndNonDirectories(t *testing.T) {
	linkFS := newCovTreeFS()
	linkFS.links["/ws/a"] = "/elsewhere"
	if err := checkRealParents(linkFS, "/ws", "/ws/a/f", map[string]bool{"/ws": true}); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("link parent error = %v", err)
	}
	fileFS := newCovTreeFS()
	fileFS.files["/ws/a"] = []byte("x")
	if err := checkRealParents(fileFS, "/ws", "/ws/a/f", map[string]bool{"/ws": true}); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("file parent error = %v", err)
	}
	failFS := newCovTreeFS()
	failFS.fail = func(*proto.FxReq) error { return syscall.EIO }
	if err := checkRealParents(failFS, "/ws", "/ws/a/f", map[string]bool{"/ws": true}); !errors.Is(err, syscall.EIO) {
		t.Fatalf("stat error = %v", err)
	}
	okFS := newCovTreeFS()
	okFS.dirs["/ws/a"] = true
	if err := checkRealParents(okFS, "/ws", "/ws/a/f", map[string]bool{"/ws": true}); err != nil {
		t.Fatalf("real directory refused: %v", err)
	}
	if err := checkRealParents(okFS, "/ws", "/ws", nil); err != nil {
		t.Fatalf("workspace root refused: %v", err)
	}
	if err := checkRealParents(okFS, "/ws", "/ws/a/f", map[string]bool{"/ws": true, "/ws/a": true}); err != nil {
		t.Fatalf("verified parent was rechecked and refused: %v", err)
	}
}

// mkdirAll treats an existing directory as the idempotent case, recurses when
// the daemon says the parent is missing, and does so at most once per level.
func TestMkdirAll__CreatesMissingParentsOnceAndAcceptsExistingDirectory(t *testing.T) {
	existing := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		switch r.Op {
		case proto.FxMkdir:
			return nil, syscall.EEXIST
		case proto.FxStat:
			return &proto.FxResp{Kind: proto.KStat, Attr: proto.Attr{Mode: syscall.S_IFDIR}}, nil
		}
		return nil, errCovUnexpected(r)
	}}
	if err := mkdirAll(existing, "/a", 0o755); err != nil {
		t.Fatalf("existing directory: %v", err)
	}

	conflict := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		switch r.Op {
		case proto.FxMkdir:
			return nil, syscall.EEXIST
		case proto.FxStat:
			return &proto.FxResp{Kind: proto.KStat, Attr: proto.Attr{Mode: syscall.S_IFREG}}, nil
		}
		return nil, errCovUnexpected(r)
	}}
	if err := mkdirAll(conflict, "/a", 0o755); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("existing file: %v", err)
	}

	var tries []string
	missingParent := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		if r.Op != proto.FxMkdir {
			return nil, errCovUnexpected(r)
		}
		tries = append(tries, r.Path)
		if r.Path == "/a/b" && len(tries) == 1 {
			return nil, syscall.ENOENT
		}
		return &proto.FxResp{Kind: proto.KOk}, nil
	}}
	if err := mkdirAll(missingParent, "/a/b", 0o755); err != nil {
		t.Fatalf("missing parent: %v", err)
	}
	if strings.Join(tries, ",") != "/a/b,/a,/a/b" {
		t.Fatalf("mkdir attempts = %v, want the child, parent, child", tries)
	}

	var attempts int
	secondFailure := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		if r.Op != proto.FxMkdir {
			return nil, errCovUnexpected(r)
		}
		switch r.Path {
		case "/a/b":
			attempts++
			if attempts == 1 {
				return nil, syscall.ENOENT
			}
			return nil, syscall.EIO
		}
		return &proto.FxResp{Kind: proto.KOk}, nil
	}}
	if err := mkdirAll(secondFailure, "/a/b", 0o755); !errors.Is(err, syscall.EIO) {
		t.Fatalf("second mkdir error = %v", err)
	}

	other := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		return nil, syscall.EACCES
	}}
	if err := mkdirAll(other, "/a", 0o755); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("mkdir error = %v", err)
	}
}

// A directory created concurrently by another writer answers EEXIST on the
// retry; it is the same idempotent case, not a failure.
func TestMkdirAllConcurrentCreate__AcceptsDirectoryThatAppeared(t *testing.T) {
	var attempts int
	fs := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		switch r.Op {
		case proto.FxMkdir:
			if r.Path == "/a/b" {
				attempts++
				if attempts == 1 {
					return nil, syscall.ENOENT
				}
				return nil, syscall.EEXIST
			}
			return &proto.FxResp{Kind: proto.KOk}, nil
		case proto.FxStat:
			return &proto.FxResp{Kind: proto.KStat, Attr: proto.Attr{Mode: syscall.S_IFDIR}}, nil
		}
		return nil, errCovUnexpected(r)
	}}
	if err := mkdirAll(fs, "/a/b", 0o755); err != nil {
		t.Fatalf("directory that appeared during creation was refused: %v", err)
	}
}

// requireDir accepts only an existing directory; any other occupant is a
// conflict the caller has to resolve.
func TestRequireDir__AcceptsOnlyDirectories(t *testing.T) {
	dir := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		return &proto.FxResp{Kind: proto.KStat, Attr: proto.Attr{Mode: syscall.S_IFDIR}}, nil
	}}
	if err := requireDir(dir, "/a"); err != nil {
		t.Fatalf("directory refused: %v", err)
	}
	file := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		return &proto.FxResp{Kind: proto.KStat, Attr: proto.Attr{Mode: syscall.S_IFREG}}, nil
	}}
	if err := requireDir(file, "/a"); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("file accepted: %v", err)
	}
	failing := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		return nil, syscall.ENOENT
	}}
	if err := requireDir(failing, "/a"); !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("stat error = %v", err)
	}
}

// symlink replaces an existing name and reports a failure at either step; a
// link that already exists is not an error on its own.
func TestSymlink__ReplacesExistingNameOrReportsFailure(t *testing.T) {
	ok := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		return &proto.FxResp{Kind: proto.KOk}, nil
	}}
	if err := symlink(ok, "/a", "target"); err != nil {
		t.Fatalf("create: %v", err)
	}

	var calls int
	replace := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		switch r.Op {
		case proto.FxSymlink:
			calls++
			if calls == 1 {
				return nil, syscall.EEXIST
			}
			return &proto.FxResp{Kind: proto.KOk}, nil
		case proto.FxUnlink:
			return &proto.FxResp{Kind: proto.KOk}, nil
		}
		return nil, errCovUnexpected(r)
	}}
	if err := symlink(replace, "/a", "target"); err != nil {
		t.Fatalf("replace: %v", err)
	}
	if calls != 2 || !covHasOp(replace, proto.FxUnlink) {
		t.Fatalf("replace ops = %v", covOps(replace))
	}

	other := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		return nil, syscall.EPERM
	}}
	if err := symlink(other, "/a", "target"); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("create error = %v", err)
	}

	unlinkFails := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		switch r.Op {
		case proto.FxSymlink:
			return nil, syscall.EEXIST
		case proto.FxUnlink:
			return nil, syscall.ENOTEMPTY
		}
		return nil, errCovUnexpected(r)
	}}
	if err := symlink(unlinkFails, "/a", "target"); !errors.Is(err, syscall.ENOTEMPTY) {
		t.Fatalf("unlink error = %v", err)
	}
}

// Validate refuses a seed this machine cannot read and a workspace that could
// be matched by a configured local glob once it exists.
func TestValidateUnreadableSeedAndIntersectingGlob__Refuses(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Validate(Spec{Path: "/ws", Seed: filepath.Join(t.TempDir(), "absent")}); err == nil || !strings.Contains(err.Error(), "workspace seed") {
		t.Fatalf("missing seed error = %v", err)
	}
	if err := Validate(Spec{Path: "/ws", Seed: file}); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("file seed error = %v", err)
	}

	local, err := paths.New([]string{"/srv/rsbx/tasks/*"}, false)
	if err != nil {
		t.Fatal(err)
	}
	err = Validate(Spec{Path: "/srv/rsbx/tasks/t1", Local: local})
	if err == nil || !strings.Contains(err.Error(), "could intersect local glob") {
		t.Fatalf("workspace inside a local glob accepted: %v", err)
	}
}

// CheckStart distinguishes "the directory is not there" from other daemon
// failures, and never starts the session in either case.
func TestCheckStartDaemonFailure__PropagatesError(t *testing.T) {
	fs := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		return nil, syscall.EIO
	}}
	err := CheckStart(fs, Spec{Path: "/ws"})
	if !errors.Is(err, syscall.EIO) || !strings.Contains(err.Error(), "/ws") {
		t.Fatalf("error = %v", err)
	}
}

// within and resolve are the textual comparisons the overlap rules rest on;
// the root parent case and a missing tail are the boundary cases.
func TestPathHelpers__CompareAtRootAndResolveMissingTail(t *testing.T) {
	if !within("/a/b", "/") || !within("/a", "/a") || !within("/a", "/a/b/..") {
		t.Error("within did not recognise a root or equal parent")
	}
	if within("/ab", "/a") {
		t.Error("within treated a name prefix as a child")
	}
	missing := filepath.Join(t.TempDir(), "missing", "leaf")
	if got := resolve(missing); got != missing {
		t.Errorf("resolve(%q) = %q, want the unresolved path", missing, got)
	}
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(real, alias); err != nil {
		t.Fatal(err)
	}
	if got := resolve(filepath.Join(alias, "leaf")); got != filepath.Join(real, "leaf") {
		t.Errorf("resolve through an alias = %q, want the real tail", got)
	}
}

// A link that the destination refuses to remove is reported, not overwritten:
// the workspace bytes would otherwise land on the link's target instead.
func TestWriteFileExistingSymlinkUnlinkFailure__ReturnsError(t *testing.T) {
	local := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(local, []byte("owned"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := newCovTreeFS()
	remote := "/ws/f"
	fs.links[remote] = "/etc/passwd"
	fs.fail = func(r *proto.FxReq) error {
		if r.Op == proto.FxUnlink {
			return syscall.EPERM
		}
		return nil
	}
	if err := writeFile(fs, local, remote, 0o644); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("error = %v, want EPERM", err)
	}
	if covHasOp(fs, proto.FxOpen) {
		t.Fatal("write proceeded through a link that could not be removed")
	}
}

// A source that stops returning bytes (here: a directory opened by mistake)
// has to abort the transfer and close the descriptor; the stored prefix is not
// a complete workspace file.
func TestWriteFileSourceReadFailure__ClosesAndReturnsError(t *testing.T) {
	fs := newCovTreeFS()
	err := writeFile(fs, t.TempDir(), "/ws/f", 0o644)
	if !errors.Is(err, syscall.EISDIR) {
		t.Fatalf("error = %v, want EISDIR from the source read", err)
	}
	if !covHasOp(fs, proto.FxClose) {
		t.Fatal("handle left open after the source read failed")
	}
}

// A parent that cannot be created is reported instead of retrying the child;
// the recursion exists to create missing ancestors, not to spin.
func TestMkdirAllParentFailure__StopsRecursion(t *testing.T) {
	var attempts int
	fs := &covScriptFS{respond: func(r *proto.FxReq) (*proto.FxResp, error) {
		if r.Op != proto.FxMkdir {
			return nil, errCovUnexpected(r)
		}
		if r.Path == "/a/b" {
			attempts++
			if attempts == 1 {
				return nil, syscall.ENOENT
			}
		}
		return nil, syscall.EIO
	}}
	if err := mkdirAll(fs, "/a/b", 0o755); !errors.Is(err, syscall.EIO) {
		t.Fatalf("error = %v, want the parent's EIO", err)
	}
	if attempts != 1 {
		t.Fatalf("child mkdir attempts = %d, want no retry after the parent failed", attempts)
	}
}

// A seed directory this machine cannot list cannot be copied faithfully, so
// the walk error is the answer rather than a silently partial workspace.
func TestWriteSeedUnreadableDirectory__ReportsWalkError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a 0000 directory")
	}
	seed := t.TempDir()
	dir := filepath.Join(seed, "closed")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	fs := newCovTreeFS()
	if err := writeSeed(fs, Spec{Path: "/ws", Seed: seed}); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("error = %v, want a permission error from the walk", err)
	}
	if len(fs.calls) != 0 {
		t.Fatal("daemon was contacted before the seed could be read")
	}
}

// A destination file that cannot be made writable must stop the write before
// it is opened; otherwise the open succeeds and the mode change fails later
// with the bytes already truncated.
func TestWriteFileExistingFileChmodFailure__StopsBeforeOpening(t *testing.T) {
	local := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(local, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := newCovTreeFS()
	remote := "/ws/f"
	fs.files[remote] = []byte("old")
	fs.modes[remote] = 0o444
	fs.fail = func(r *proto.FxReq) error {
		if r.Op == proto.FxChmod {
			return syscall.EPERM
		}
		return nil
	}
	if err := writeFile(fs, local, remote, 0o600); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("error = %v, want EPERM", err)
	}
	if covHasOp(fs, proto.FxOpen) {
		t.Fatal("file was opened before it could be made writable")
	}
	if got := string(fs.files[remote]); got != "old" {
		t.Fatalf("destination content changed: %q", got)
	}
}
