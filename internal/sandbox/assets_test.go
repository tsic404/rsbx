//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"rsbx/internal/config"
	"rsbx/internal/paths"
)

const covASeals = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL

// covAELF builds a minimal native ELF header. It is enough for the helper
// validator, which reads the class, machine, program headers and dynamic
// sections rather than executing the file.
func covAELF(t *testing.T, class byte, machine uint16, interp bool) []byte {
	t.Helper()
	header := make([]byte, 64)
	copy(header, "\x7fELF")
	header[4] = class
	header[5] = 1                                 // little endian
	header[6] = 1                                 // EV_CURRENT
	binary.LittleEndian.PutUint16(header[16:], 3) // ET_DYN
	binary.LittleEndian.PutUint16(header[18:], machine)
	binary.LittleEndian.PutUint32(header[20:], 1)
	phnum := uint16(0)
	phoff := uint64(0)
	if interp {
		phoff, phnum = 64, 1
	}
	binary.LittleEndian.PutUint64(header[32:], phoff)
	binary.LittleEndian.PutUint16(header[52:], 64) // e_ehsize
	binary.LittleEndian.PutUint16(header[54:], 56) // e_phentsize
	binary.LittleEndian.PutUint16(header[56:], phnum)
	binary.LittleEndian.PutUint16(header[58:], 64) // e_shentsize
	if !interp {
		return header
	}
	phdr := make([]byte, 56)
	binary.LittleEndian.PutUint32(phdr[0:], 3) // PT_INTERP
	return append(header, phdr...)
}

func covANativeMachine(t *testing.T) uint16 {
	t.Helper()
	switch runtime.GOARCH {
	case "amd64":
		return 62 // EM_X86_64
	case "arm64":
		return 183 // EM_AARCH64
	default:
		t.Skipf("no native helper ABI for %s", runtime.GOARCH)
		return 0
	}
}

func covAWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
}

func TestSealedPayload__IsReadableAndImmutable(t *testing.T) {
	body := []byte(`{"argv":["/bin/sh"]}`)
	f, err := sealedPayload("rsbx-sealed-test", body)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	seals, err := unix.FcntlInt(f.Fd(), unix.F_GET_SEALS, 0)
	if err != nil {
		t.Fatal(err)
	}
	if seals&covASeals != covASeals {
		t.Fatalf("payload seals %#x do not cover %#x", seals, covASeals)
	}
	// sealedPayload rewinds: the launcher reads from offset zero.
	got, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("payload read back %q, want %q", got, body)
	}
	if _, err := f.Write([]byte("x")); err == nil {
		t.Fatal("sealed payload accepted a write")
	}
	if _, err := f.WriteAt([]byte("x"), 0); err == nil {
		t.Fatal("sealed payload accepted a positioned write")
	}
}

func TestNativeHelper__RequiresStaticNativeBinary(t *testing.T) {
	dir := t.TempDir()
	machine := covANativeMachine(t)
	for _, tc := range []struct {
		name    string
		data    []byte
		wantErr bool
	}{
		{"static_native", covAELF(t, 2, machine, false), false},
		{"not_elf", []byte("#!/bin/sh\n"), true},
		{"empty", nil, true},
		{"thirty_two_bit", covAELF(t, 1, machine, false), true},
		{"wrong_machine", covAELF(t, 2, machine^1, false), true},
		{"interpreter", covAELF(t, 2, machine, true), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name)
			covAWriteFile(t, path, tc.data, 0o755)
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			err = nativeHelper(f)
			if tc.wantErr && err == nil {
				t.Fatal("helper accepted")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("static native helper rejected: %v", err)
			}
		})
	}
}

func TestBytesEqual__ComparesContent(t *testing.T) {
	for _, tc := range []struct {
		name string
		a, b []byte
		want bool
	}{
		{"both_empty", nil, nil, true},
		{"equal", []byte("abc"), []byte("abc"), true},
		{"different_length", []byte("abc"), []byte("ab"), false},
		{"different_byte", []byte("abc"), []byte("abd"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := bytesEqual(tc.a, tc.b); got != tc.want {
				t.Fatalf("bytesEqual(%q, %q) = %v", tc.a, tc.b, got)
			}
		})
	}
}

func TestVerifyAssetBytes__ChecksSizeAndDigest(t *testing.T) {
	dir := t.TempDir()
	content := []byte("#!/bin/sh\necho snapshot\n")
	sum := sha256.Sum256(content)
	asset := execAsset{Path: "/bin/tool", Size: int64(len(content)), Digest: hex.EncodeToString(sum[:])}
	path := filepath.Join(dir, "tool")
	covAWriteFile(t, path, content, 0o755)
	if err := verifyAssetBytes(path, asset); err != nil {
		t.Fatalf("matching snapshot bytes rejected: %v", err)
	}
	tampered := filepath.Join(dir, "tampered")
	sameLength := bytes.Clone(content)
	sameLength[len(sameLength)-2] ^= 0x01
	covAWriteFile(t, tampered, sameLength, 0o755)
	if err := verifyAssetBytes(tampered, asset); err == nil ||
		!strings.Contains(err.Error(), "bytes differ") {
		t.Fatalf("same-size tampered bytes accepted: %v", err)
	}
	short := filepath.Join(dir, "short")
	covAWriteFile(t, short, content[:4], 0o755)
	if err := verifyAssetBytes(short, asset); err == nil || !strings.Contains(err.Error(), "different file") {
		t.Fatalf("different size accepted: %v", err)
	}
	if err := verifyAssetBytes(filepath.Join(dir, "missing"), asset); err == nil {
		t.Fatal("missing asset accepted")
	}
	if err := verifyAssetBytes(dir, asset); err == nil {
		t.Fatal("directory accepted as an asset")
	}
}

// covAAssetPlan builds a plan whose helpers and cache locations are real
// files, which is what captureExecAssets needs.
func covAAssetPlan(t *testing.T) (*Plan, string) {
	t.Helper()
	root := t.TempDir()
	machine := covANativeMachine(t)
	elf := covAELF(t, 2, machine, false)
	cfg := config.Default()
	cfg.Sandbox.Cache = filepath.Join(root, "store")
	cfg.Sandbox.Mount = filepath.Join(root, "mount")
	if err := os.Mkdir(cfg.Sandbox.Cache, 0o700); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(root, "cache")
	if err := os.Mkdir(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	tramp := filepath.Join(root, "rsbx-tramp")
	guard := filepath.Join(root, "rsbx-guard")
	covAWriteFile(t, tramp, elf, 0o755)
	covAWriteFile(t, guard, elf, 0o755)
	local, err := paths.New(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	return &Plan{
		Cfg:        cfg,
		Mount:      cfg.Sandbox.Mount,
		Cache:      cache,
		Trampoline: tramp,
		Guard:      guard,
		Local:      local,
	}, root
}

func TestCaptureExecAssetsUnsetCache__IsRejected(t *testing.T) {
	plan, _ := covAAssetPlan(t)
	cases := []*Plan{
		{Cfg: nil},
		{Cfg: &config.Config{}, Cache: plan.Cache},
		{Cfg: plan.Cfg, Cache: ""},
	}
	for i, broken := range cases {
		if _, err := captureExecAssets(context.Background(), broken, &launchSpec{}); err == nil ||
			!strings.Contains(err.Error(), "cache") {
			t.Fatalf("case %d: unset cache accepted: %v", i, err)
		}
	}
}

func TestCaptureExecAssetsWritableLocalOverlap__IsRejected(t *testing.T) {
	plan, root := covAAssetPlan(t)
	tree := filepath.Join(root, "agent-home")
	if err := os.Mkdir(tree, 0o700); err != nil {
		t.Fatal(err)
	}
	local, err := paths.New([]string{tree}, false)
	if err != nil {
		t.Fatal(err)
	}
	plan.Local = local
	plan.Cfg.Sandbox.Cache = filepath.Join(tree, "cache")
	if _, err := captureExecAssets(context.Background(), plan, &launchSpec{}); err == nil ||
		!strings.Contains(err.Error(), "overlaps a writable local tree") {
		t.Fatalf("cache inside a writable local tree accepted: %v", err)
	}
}

func TestCaptureExecAssetsInvalidAsset__IsRejected(t *testing.T) {
	plan, root := covAAssetPlan(t)
	for _, tc := range []struct {
		name   string
		mutate func(*Plan, *launchSpec)
		want   string
	}{
		{
			name:   "nonabsolute_source",
			mutate: func(p *Plan, _ *launchSpec) { p.Trampoline = "relative/tramp" },
			want:   "nonabsolute",
		},
		{
			name:   "missing_helper",
			mutate: func(p *Plan, _ *launchSpec) { p.Trampoline = filepath.Join(root, "missing") },
			want:   "open native asset",
		},
		{
			name:   "helper_is_directory",
			mutate: func(p *Plan, _ *launchSpec) { p.Guard = root },
			want:   "not a concrete regular file",
		},
		{
			name: "dynamic_helper",
			mutate: func(p *Plan, _ *launchSpec) {
				p.Trampoline = filepath.Join(root, "dynamic-tramp")
				covAWriteFile(t, p.Trampoline, []byte("#!/bin/sh\n"), 0o755)
			},
			want: "not an ELF binary",
		},
		{
			name: "non_executable_local",
			mutate: func(_ *Plan, s *launchSpec) {
				plain := filepath.Join(root, "plain")
				covAWriteFile(t, plain, []byte("data"), 0o644)
				s.LocalAllow = []string{plain}
			},
			want: "not executable",
		},
		{
			name: "relative_local_allow",
			mutate: func(_ *Plan, s *launchSpec) {
				s.LocalAllow = []string{"relative/program"}
			},
			want: "nonabsolute",
		},
		{
			name: "cache_location_missing",
			mutate: func(p *Plan, _ *launchSpec) {
				p.Cache = filepath.Join(root, "missing-cache")
			},
			want: "no such file",
		},
		{
			name: "local_inside_writable_tree",
			mutate: func(p *Plan, s *launchSpec) {
				tree := filepath.Join(root, "writable")
				if err := os.Mkdir(tree, 0o700); err != nil {
					t.Fatal(err)
				}
				local, err := paths.New([]string{tree}, false)
				if err != nil {
					t.Fatal(err)
				}
				p.Local = local
				program := filepath.Join(tree, "program")
				covAWriteFile(t, program, []byte("x"), 0o755)
				s.LocalAllow = []string{program}
			},
			want: "overlaps a writable local tree",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			broken, _ := covAAssetPlan(t)
			broken.Mount = plan.Mount
			spec := &launchSpec{}
			tc.mutate(broken, spec)
			if _, err := captureExecAssets(context.Background(), broken, spec); err == nil ||
				!strings.Contains(err.Error(), tc.want) {
				t.Fatalf("invalid asset accepted: %v", err)
			}
		})
	}
}

func TestCaptureExecAssets__PinsHelpersAndPolicyFiles(t *testing.T) {
	plan, root := covAAssetPlan(t)
	home := filepath.Join(root, "agent-home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(home, "agent")
	programBytes := []byte("#!/bin/sh\necho agent\n")
	covAWriteFile(t, program, programBytes, 0o755)
	runtimeFile := filepath.Join(home, "lib.dat")
	runtimeBytes := []byte("runtime data")
	covAWriteFile(t, runtimeFile, runtimeBytes, 0o644)
	alias := filepath.Join(home, "agent-alias")
	if err := os.Link(program, alias); err != nil {
		t.Fatal(err)
	}
	spec := &launchSpec{
		LocalAllow:   []string{program, program, alias},
		RuntimePaths: []string{runtimeFile},
	}
	owner, err := captureExecAssets(context.Background(), plan, spec)
	if err != nil {
		t.Fatal(err)
	}
	assetDir := spec.HelperDir
	defer func() {
		owner.Close()
		if _, err := os.Stat(assetDir); !os.IsNotExist(err) {
			t.Errorf("asset directory survived Close: %v", err)
		}
	}()
	if owner.dir == nil {
		t.Fatal("asset directory descriptor not retained")
	}
	if !filepath.IsAbs(assetDir) {
		t.Fatalf("helper directory %q is not absolute", assetDir)
	}
	kinds := map[string]string{}
	digests := map[string]string{}
	for _, asset := range spec.Assets {
		kinds[asset.Path] = asset.Kind
		digests[asset.Path] = asset.Digest
		if _, err := os.Stat(filepath.Join(assetDir, asset.Name)); err != nil {
			t.Errorf("%s is not pinned in the helper directory: %v", asset.Path, err)
		}
	}
	wantKinds := map[string]string{
		TrampolinePath: "gateway",
		GuardPath:      "guard",
		program:        "local",
		alias:          "local",
		runtimeFile:    "runtime",
	}
	for path, want := range wantKinds {
		if kinds[path] != want {
			t.Errorf("%s kind = %q, want %q", path, kinds[path], want)
		}
	}
	programSum := sha256.Sum256(programBytes)
	if digests[program] != hex.EncodeToString(programSum[:]) {
		t.Errorf("program digest = %s", digests[program])
	}
	if len(spec.Assets) != len(wantKinds) {
		t.Fatalf("captured %d assets, want %d: %+v", len(spec.Assets), len(wantKinds), spec.Assets)
	}
	// A hardlinked alias names the same immutable object, so both entries must
	// point at one pinned name.
	names := map[string]string{}
	for _, asset := range spec.Assets {
		names[asset.Path] = asset.Name
	}
	if names[program] == "" || names[program] != names[alias] {
		t.Fatalf("alias pinned separately: %q vs %q", names[program], names[alias])
	}
	pinned, err := os.ReadFile(filepath.Join(assetDir, "rsbx-tramp"))
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile(plan.Trampoline)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pinned, source) {
		t.Error("trampoline snapshot differs from the helper it came from")
	}
}

// The cache key is the source's identity; a corrupted snapshot and a replaced
// one are both rebuilt, and a symlink at the object path is never followed.
func TestCacheSnapshotReplacedObject__IsRebuilt(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "exec-assets")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "program")
	original := []byte("#!/bin/sh\necho GOOD\n")
	covAWriteFile(t, src, original, 0o755)
	capture := func() cachedSnapshot {
		t.Helper()
		f, identity := openStat(t, src)
		snapshot, err := cacheSnapshot(context.Background(), store, f, identity)
		f.Close()
		if err != nil {
			t.Fatalf("capture: %v", err)
		}
		return snapshot
	}
	first := capture()
	if err := os.Remove(first.object); err != nil {
		t.Fatal(err)
	}
	// A link at the cache object's name must not redirect the snapshot read.
	if err := os.Symlink(src, first.object); err != nil {
		t.Fatal(err)
	}
	second := capture()
	info, err := os.Lstat(second.object)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("cache object is still a %v", info.Mode().Type())
	}
	body, err := os.ReadFile(second.object)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, original) {
		t.Fatalf("rebuilt snapshot content %q", body)
	}
}

func TestCacheSnapshotNonRegularObject__IsRebuilt(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "exec-assets")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "program")
	original := []byte("#!/bin/sh\necho GOOD\n")
	covAWriteFile(t, src, original, 0o755)
	f, identity := openStat(t, src)
	first, err := cacheSnapshot(context.Background(), store, f, identity)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(first.object); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(first.object, 0o700); err != nil {
		t.Fatal(err)
	}
	f, identity = openStat(t, src)
	second, err := cacheSnapshot(context.Background(), store, f, identity)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(second.object)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("cache object is still a %v", info.Mode().Type())
	}
}

func TestCacheSnapshotUnremovableObject__IsReported(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "exec-assets")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "program")
	covAWriteFile(t, src, []byte("#!/bin/sh\n"), 0o755)
	f, identity := openStat(t, src)
	first, err := cacheSnapshot(context.Background(), store, f, identity)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(first.object); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(first.object, 0o700); err != nil {
		t.Fatal(err)
	}
	covAWriteFile(t, filepath.Join(first.object, "stale"), []byte("x"), 0o600)
	f, identity = openStat(t, src)
	defer f.Close()
	if _, err := cacheSnapshot(context.Background(), store, f, identity); err == nil {
		t.Fatal("non-empty directory at the cache object was ignored")
	}
}

// A session that ends during capture releases its staging directory rather
// than leaving a half-pinned tree behind.
func TestCaptureExecAssetsCanceled__IsRefused(t *testing.T) {
	plan, _ := covAAssetPlan(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := captureExecAssets(ctx, plan, &launchSpec{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled capture = %v", err)
	}
}

func TestCacheSnapshotLockHeld__WaitsForContext(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "exec-assets")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "program")
	covAWriteFile(t, src, []byte("#!/bin/sh\n"), 0o755)
	f, identity := openStat(t, src)
	defer f.Close()
	lock := filepath.Join(store, assetKey(statIdentity(identity))+".lock")
	fd, err := unix.Open(lock, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Flock(fd, unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	defer unix.Flock(fd, unix.LOCK_UN)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if _, err := cacheSnapshot(ctx, store, f, identity); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("snapshot behind a held lock = %v", err)
	}
}

func TestCacheSnapshotUnwritableStore__IsReported(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "exec-assets")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "program")
	covAWriteFile(t, src, []byte("#!/bin/sh\n"), 0o755)
	f, identity := openStat(t, src)
	defer f.Close()
	if err := os.Chmod(store, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(store, 0o700) })
	if _, err := cacheSnapshot(context.Background(), store, f, identity); err == nil {
		t.Fatal("snapshot into an unwritable store succeeded")
	}
}

func TestCacheSnapshotCanceledContext__IsRefused(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "exec-assets")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "program")
	covAWriteFile(t, src, []byte("#!/bin/sh\n"), 0o755)
	f, identity := openStat(t, src)
	defer f.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cacheSnapshot(ctx, store, f, identity); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled snapshot = %v", err)
	}
}

func TestCacheSnapshotClosedSource__IsRefused(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "exec-assets")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "program")
	covAWriteFile(t, src, []byte("#!/bin/sh\n"), 0o755)
	f, identity := openStat(t, src)
	f.Close()
	if _, err := cacheSnapshot(context.Background(), store, f, identity); err == nil {
		t.Fatal("closed source accepted")
	}
}

func TestExecAssetsClose__ReleasesOwnedDirectory(t *testing.T) {
	dir := t.TempDir()
	owned := filepath.Join(dir, "native-1")
	if err := os.Mkdir(owned, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(owned)
	if err != nil {
		t.Fatal(err)
	}
	assets := &execAssets{dir: f, path: owned}
	assets.Close()
	if _, err := os.Stat(owned); !os.IsNotExist(err) {
		t.Fatalf("owned directory survived Close: %v", err)
	}
}

func TestContextAssetReader__StopsOnCancellation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data")
	covAWriteFile(t, path, []byte("hello"), 0o600)
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	reader := contextAssetReader{ctx: context.Background(), file: f}
	buf := make([]byte, 5)
	if n, err := reader.Read(buf); err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("read = %q, %v", buf[:n], err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reader = contextAssetReader{ctx: ctx, file: f}
	if _, err := reader.Read(buf); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled read = %v", err)
	}
}

func TestExecAssetHelperPath__LivesInHelperDir(t *testing.T) {
	asset := execAsset{Name: "rsbx-guard"}
	if got, want := asset.helperPath(), filepath.Join(HelperDir, "rsbx-guard"); got != want {
		t.Fatalf("helperPath = %q, want %q", got, want)
	}
}
