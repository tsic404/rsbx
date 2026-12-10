package policy

import (
	"debug/elf"
	"encoding/binary"

	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// covELF64Paths builds a 64-bit, little-endian x86_64 image with a load
// segment covering the whole file, a dynamic segment naming the requested
// dependencies and search paths, and an optional interpreter.
func covELF64Paths(t *testing.T, loader string, needed, rpath, runpath []string) []byte {
	t.Helper()
	stringsData := []byte{0}
	add := func(text string) uint64 {
		offset := uint64(len(stringsData))
		stringsData = append(stringsData, text...)
		stringsData = append(stringsData, 0)
		return offset
	}
	var neededOffsets, rpathOffsets, runpathOffsets []uint64
	for _, name := range needed {
		neededOffsets = append(neededOffsets, add(name))
	}
	for _, path := range rpath {
		rpathOffsets = append(rpathOffsets, add(path))
	}
	for _, path := range runpath {
		runpathOffsets = append(runpathOffsets, add(path))
	}
	count := 2 + len(neededOffsets) + len(rpathOffsets) + len(runpathOffsets) + 1
	const dynamicOff = 512
	stringsOff := uint64(dynamicOff + 16*count)
	loaderOff := stringsOff + uint64(len(stringsData))
	total := loaderOff
	if loader != "" {
		total += uint64(len(loader)) + 1
	}
	entries := [][2]uint64{
		{uint64(elf.DT_STRTAB), stringsOff},
		{uint64(elf.DT_STRSZ), uint64(len(stringsData))},
	}
	for _, offset := range neededOffsets {
		entries = append(entries, [2]uint64{uint64(elf.DT_NEEDED), offset})
	}
	for _, offset := range rpathOffsets {
		entries = append(entries, [2]uint64{uint64(elf.DT_RPATH), offset})
	}
	for _, offset := range runpathOffsets {
		entries = append(entries, [2]uint64{uint64(elf.DT_RUNPATH), offset})
	}
	entries = append(entries, [2]uint64{uint64(elf.DT_NULL), 0})
	segs := []covSegment{
		{typ: elf.PT_LOAD, off: 0, vaddr: 0, size: total},
		{typ: elf.PT_DYNAMIC, off: dynamicOff, body: covDynamic(elf.ELFCLASS64, binary.LittleEndian, entries)},
	}
	if loader != "" {
		segs = append(segs, covSegment{typ: elf.PT_INTERP, off: loaderOff, body: append([]byte(loader), 0)})
	}
	file := covELFFile(t, elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_X86_64, segs)
	if int(total) > len(file) {
		file = append(file, make([]byte, int(total)-len(file))...)
	}
	copy(file[stringsOff:], stringsData)
	return file
}

func covWriteELF(t *testing.T, path string, data []byte) string {
	t.Helper()
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func covRuntimeSet(p *Policy) map[string]bool {
	set := map[string]bool{}
	for _, path := range p.RuntimePaths() {
		set[path] = true
	}
	return set
}

// expandSearchPaths substitutes the loader's path variables and splits the
// list; a value that cannot be read as a fixed host directory is refused.
func TestExpandSearchPaths__SubstitutesVariablesAndRejectsUnfixedPaths(t *testing.T) {
	image := &elfImage{machine: elf.EM_X86_64}
	got, err := expandSearchPaths([]string{"${ORIGIN}/a:$ORIGIN/b"}, "/opt/bin/prog", image)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"/opt/bin/a", "/opt/bin/b"}) {
		t.Fatalf("paths = %v", got)
	}
	got, err = expandSearchPaths([]string{"$ORIGIN/${LIB}:$ORIGIN/${PLATFORM}"}, "/opt/bin/prog", image)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"/opt/bin/lib64", "/opt/bin/x86_64"}) {
		t.Fatalf("library/platform paths = %v", got)
	}

	for _, c := range []struct{ name, value string }{
		{"relative", "relative/dir"},
		{"unresolved variable", "$ORIGIN/${UNKNOWN}"},
	} {
		if _, err := expandSearchPaths([]string{c.value}, "/opt/bin/prog", image); err == nil || !strings.Contains(err.Error(), "cannot be resolved") {
			t.Errorf("%s: error = %v", c.name, err)
		}
	}
}

// Each architecture maps to its own triplet, library and platform names; the
// wrong mapping would search a directory the host loader never reads.
func TestExpandSearchPathsPerMachine__UsesArchitectureNames(t *testing.T) {
	cases := []struct {
		machine  elf.Machine
		platform string
		lib      string
	}{
		{elf.EM_386, "i686", "lib"},
		{elf.EM_AARCH64, "aarch64", "lib"},
		{elf.EM_ARM, "arm", "lib"},
		{elf.EM_RISCV, "riscv64", "lib"},
	}
	for _, c := range cases {
		image := &elfImage{machine: c.machine}
		got, err := expandSearchPaths([]string{"$ORIGIN/${PLATFORM}/$ORIGIN/${LIB}"}, "/srv/prog", image)
		if err != nil {
			t.Fatalf("%v: %v", c.machine, err)
		}
		want := []string{filepath.Join("/srv", c.platform, "/srv", c.lib)}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%v = %v, want %v", c.machine, got, want)
		}
	}
}

// defaultLibraryDirs is the fallback when the loader cache names nothing: the
// architecture's triplet directories plus the 64-bit directories.
func TestDefaultLibraryDirs__ListsTripletAndBitnessDirectories(t *testing.T) {
	cases := []struct {
		name    string
		image   *elfImage
		want    []string
		notWant string
	}{
		{
			name:  "x86_64",
			image: &elfImage{machine: elf.EM_X86_64, class: elf.ELFCLASS64},
			want: []string{"/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu", "/lib64", "/usr/lib64",
				"/lib", "/usr/lib"},
		},
		{
			name:    "i386",
			image:   &elfImage{machine: elf.EM_386, class: elf.ELFCLASS32},
			want:    []string{"/lib/i386-linux-gnu", "/usr/lib/i386-linux-gnu", "/lib", "/usr/lib"},
			notWant: "/lib64",
		},
		{
			name:  "aarch64",
			image: &elfImage{machine: elf.EM_AARCH64, class: elf.ELFCLASS64},
			want: []string{"/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu", "/lib64", "/usr/lib64",
				"/lib", "/usr/lib"},
		},
		{
			name:    "arm",
			image:   &elfImage{machine: elf.EM_ARM, class: elf.ELFCLASS32},
			want:    []string{"/lib/arm-linux-gnueabihf", "/usr/lib/arm-linux-gnueabihf", "/lib/arm-linux-gnueabi", "/usr/lib/arm-linux-gnueabi", "/lib", "/usr/lib"},
			notWant: "/lib64",
		},
		{
			name:  "riscv64",
			image: &elfImage{machine: elf.EM_RISCV, class: elf.ELFCLASS64},
			want: []string{"/lib/riscv64-linux-gnu", "/usr/lib/riscv64-linux-gnu", "/lib64", "/usr/lib64",
				"/lib", "/usr/lib"},
		},
		{
			name:  "ppc64",
			image: &elfImage{machine: elf.EM_PPC64, class: elf.ELFCLASS64},
			want:  []string{"/lib/powerpc64le-linux-gnu", "/usr/lib/powerpc64le-linux-gnu", "/lib/powerpc64-linux-gnu", "/usr/lib/powerpc64-linux-gnu", "/lib64", "/usr/lib64", "/lib", "/usr/lib"},
		},
		{
			name:  "s390x",
			image: &elfImage{machine: elf.EM_S390, class: elf.ELFCLASS64},
			want: []string{"/lib/s390x-linux-gnu", "/usr/lib/s390x-linux-gnu", "/lib64", "/usr/lib64",
				"/lib", "/usr/lib"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := defaultLibraryDirs(c.image)
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("dirs = %v, want %v", got, c.want)
			}
			if c.notWant != "" {
				for _, dir := range got {
					if dir == c.notWant {
						t.Errorf("32-bit image searched %s", c.notWant)
					}
				}
			}
		})
	}
}

// covResolutionCompiler returns a compiler over real fixture images with the
// policy bookkeeping resolveLibrary and libraryVariants touch.
func covResolutionCompiler() *dependencyCompiler {
	p := &Policy{aliases: map[string]string{}}
	return &dependencyCompiler{
		policy: p, runtime: map[string]bool{}, images: map[string]*elfImage{},
		visited: map[string]bool{}, scriptActive: map[string]bool{},
	}
}

// resolveLibrary answers for a DT_NEEDED name with a concrete host file: an
// absolute name is checked for compatibility, a bare name is searched, and an
// incompatible absolute name is refused rather than handed to the loader.
func TestResolveLibraryAbsoluteName__RequiresCompatibleImage(t *testing.T) {
	dir := t.TempDir()
	want := covWriteELF(t, filepath.Join(dir, "want"), covELF64Paths(t, "", nil, nil, nil))
	c := covResolutionCompiler()
	image, err := c.image(want)
	if err != nil {
		t.Fatal(err)
	}
	compatible := covWriteELF(t, filepath.Join(dir, "compatible.so"), covELF64Paths(t, "", nil, nil, nil))
	got, err := c.resolveLibrary(compatible, nil, image, false)
	if err != nil || len(got) != 1 || got[0] != compatible {
		t.Fatalf("compatible absolute name = %v, %v", got, err)
	}

	foreign := covWriteELF(t, filepath.Join(dir, "foreign.so"), covELFFile(t, elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_AARCH64, []covSegment{
		{typ: elf.PT_LOAD, off: 0, vaddr: 0, size: 4096},
	}))
	if _, err := c.resolveLibrary(foreign, nil, image, false); err == nil || !strings.Contains(err.Error(), "incompatible or missing") {
		t.Fatalf("foreign library error = %v", err)
	}
	if _, err := c.resolveLibrary("lib/relative.so", nil, image, false); err == nil || !strings.Contains(err.Error(), "relative DT_NEEDED") {
		t.Fatalf("relative name error = %v", err)
	}
}

// A search directory contributes every compatible concrete file for the
// soname, including the glibc hardware-capability alternatives.
func TestResolveLibrarySearchDirectory__FindsPlainAndHwcapsVariants(t *testing.T) {
	dir := t.TempDir()
	want := covWriteELF(t, filepath.Join(dir, "want"), covELF64Paths(t, "", nil, nil, nil))
	c := covResolutionCompiler()
	image, err := c.image(want)
	if err != nil {
		t.Fatal(err)
	}
	libDir := filepath.Join(dir, "lib")
	if err := os.MkdirAll(filepath.Join(libDir, "glibc-hwcaps", "x86-64-v3"), 0o755); err != nil {
		t.Fatal(err)
	}
	plain := covWriteELF(t, filepath.Join(libDir, "libdep.so"), covELF64Paths(t, "", nil, nil, nil))
	variant := covWriteELF(t, filepath.Join(libDir, "glibc-hwcaps", "x86-64-v3", "libdep.so"), covELF64Paths(t, "", nil, nil, nil))
	got, err := c.resolveLibrary("libdep.so", []string{libDir}, image, true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{variant, plain}) {
		t.Fatalf("variants = %v, want the hardware variant then the plain file", got)
	}
	if got, err := c.resolveLibrary("libdep.so", []string{libDir}, image, false); err != nil || !reflect.DeepEqual(got, []string{plain}) {
		t.Fatalf("without hardware variants = %v, %v", got, err)
	}
}

// libraryVariants reports only files of the same machine, class and byte
// order; a foreign architecture in the same directory is not an alternative.
func TestLibraryVariants__SkipsForeignArchitecture(t *testing.T) {
	dir := t.TempDir()
	want := covWriteELF(t, filepath.Join(dir, "want"), covELF64Paths(t, "", nil, nil, nil))
	c := covResolutionCompiler()
	image, err := c.image(want)
	if err != nil {
		t.Fatal(err)
	}
	libDir := filepath.Join(dir, "lib")
	if err := os.MkdirAll(filepath.Join(libDir, "glibc-hwcaps", "v3"), 0o755); err != nil {
		t.Fatal(err)
	}
	covWriteELF(t, filepath.Join(libDir, "glibc-hwcaps", "v3", "libdep.so"), covELF64Paths(t, "", nil, nil, nil))
	covWriteELF(t, filepath.Join(libDir, "libdep.so"), covELFFile(t, elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_AARCH64, []covSegment{
		{typ: elf.PT_LOAD, off: 0, vaddr: 0, size: 4096},
	}))
	got := c.libraryVariants(libDir, "libdep.so", image, true)
	if len(got) != 1 || got[0] != filepath.Join(libDir, "glibc-hwcaps", "v3", "libdep.so") {
		t.Fatalf("variants = %v, want only the compatible one", got)
	}
}

// The loader cache is consulted before the built-in directory list; a
// NODEFLIB image stops at the cache, and a miss is an error, never a wildcard.
func TestResolveLibraryCacheAndDefaults__UseOnlyCompatibleFiles(t *testing.T) {
	dir := t.TempDir()
	want := covWriteELF(t, filepath.Join(dir, "want"), covELF64Paths(t, "", nil, nil, nil))
	c := covResolutionCompiler()
	image, err := c.image(want)
	if err != nil {
		t.Fatal(err)
	}
	cached := covWriteELF(t, filepath.Join(dir, "cached.so"), covELF64Paths(t, "", nil, nil, nil))
	c.cache = map[string][]string{"libcache.so": {cached}, "libforeign.so": {filepath.Join(dir, "foreign.so")}}
	covWriteELF(t, filepath.Join(dir, "foreign.so"), covELFFile(t, elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_AARCH64, []covSegment{
		{typ: elf.PT_LOAD, off: 0, vaddr: 0, size: 4096},
	}))
	if got, err := c.resolveLibrary("libcache.so", nil, image, true); err != nil || !reflect.DeepEqual(got, []string{cached}) {
		t.Fatalf("cache hit = %v, %v", got, err)
	}
	if _, err := c.resolveLibrary("libforeign.so", nil, image, true); err == nil || !strings.Contains(err.Error(), "not present") {
		t.Fatalf("incompatible cache entry error = %v", err)
	}
	nodeflib := &elfImage{machine: elf.EM_X86_64, class: elf.ELFCLASS64, data: elf.ELFDATA2LSB, flags1: uint64(elf.DF_1_NODEFLIB)}
	if _, err := c.resolveLibrary("libabsent.so", nil, nodeflib, true); err == nil || !strings.Contains(err.Error(), "not present") {
		t.Fatalf("NODEFLIB error = %v", err)
	}
}

// A host with a glibc runtime has its libc in the built-in triplet directory;
// this is the last-resort lookup used when the cache names nothing. The host
// prerequisite is established here without resolveLibrary: the test looks for
// a compatible libc.so.6 in the same built-in directories itself. A host that
// has one must resolve, so a lookup error is a failure; only a host with no
// compatible native libc (musl) skips, with that independently-found reason.
func TestResolveLibraryDefaultDirectories__FindsHostLibcWhenPresent(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: reads the running host's native libc, not a unit fixture")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("locate test binary: %v", err)
	}
	c := covResolutionCompiler()
	image, err := c.image(exe)
	if err != nil {
		t.Skipf("read test binary image: %v", err)
	}
	var hostLibc []string
	for _, dir := range defaultLibraryDirs(image) {
		candidate := filepath.Join(dir, "libc.so.6")
		if _, err := os.Stat(candidate); err != nil {
			continue
		}
		if c.compatible(candidate, image) {
			hostLibc = append(hostLibc, candidate)
		}
	}
	if len(hostLibc) == 0 {
		t.Skipf("host has no compatible native libc.so.6 in %v (musl host?)", defaultLibraryDirs(image))
	}
	got, err := c.resolveLibrary("libc.so.6", nil, image, true)
	if err != nil {
		t.Fatalf("resolveLibrary(libc.so.6) with the host libc at %v: %v", hostLibc, err)
	}
	if len(got) == 0 || !filepath.IsAbs(got[0]) {
		t.Fatalf("default-directory result = %v", got)
	}
	for _, library := range got {
		for _, want := range hostLibc {
			if library == want {
				return
			}
		}
	}
	t.Fatalf("default-directory result = %v, want it to contain the host libc at %v", got, hostLibc)
}

// compatible is the gate that keeps another architecture out; a missing or
// non-ELF file is not a compatible library.
func TestCompatible__RejectsMissingAndForeignImages(t *testing.T) {
	dir := t.TempDir()
	want := covWriteELF(t, filepath.Join(dir, "want"), covELF64Paths(t, "", nil, nil, nil))
	c := covResolutionCompiler()
	image, err := c.image(want)
	if err != nil {
		t.Fatal(err)
	}
	if c.compatible(filepath.Join(dir, "absent"), image) {
		t.Error("missing file reported as compatible")
	}
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("not elf"), 0o755); err != nil {
		t.Fatal(err)
	}
	if c.compatible(plain, image) {
		t.Error("plain file reported as compatible")
	}
	if !c.compatible(want, image) {
		t.Error("the image itself is not compatible with itself")
	}
}

// Dependency discovery follows the search path in loader order and resolves
// each name to a concrete file, deduplicating repeated rpath entries.
func TestInspectSearchPaths__DeduplicatesAndAddsEnvironmentDirectory(t *testing.T) {
	t.Setenv("LD_LIBRARY_PATH", "")
	dir := t.TempDir()
	loader := covWriteELF(t, filepath.Join(dir, "loader"), elfFixture("", nil, "", true))
	libDir := filepath.Join(dir, "lib")
	envDir := filepath.Join(dir, "envlib")
	for _, sub := range []string{libDir, envDir} {
		if err := os.Mkdir(sub, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	dep := covWriteELF(t, filepath.Join(libDir, "libdep.so"), elfFixture("", nil, "", true))
	envDep := covWriteELF(t, filepath.Join(envDir, "libenv.so"), elfFixture("", nil, "", true))
	program := covWriteELF(t, filepath.Join(dir, "program"), covELF64Paths(t,
		loader,
		[]string{"libdep.so", "libenv.so"},
		[]string{"$ORIGIN/lib", "${ORIGIN}/lib", "$ORIGIN/lib"},
		nil,
	))
	t.Setenv("LD_LIBRARY_PATH", "$ORIGIN/envlib")

	p, err := New([]string{program})
	if err != nil {
		t.Fatalf("compile policy: %v", err)
	}
	runtime := covRuntimeSet(p)
	for _, want := range []string{loader, dep, envDep} {
		if !runtime[want] {
			t.Errorf("runtime asset %s missing: %v", want, p.RuntimePaths())
		}
	}
	for path := range runtime {
		fi, err := os.Stat(path)
		if err != nil || !fi.Mode().IsRegular() {
			t.Errorf("runtime grant %q is not a concrete file: %v", path, err)
		}
	}
}

// A runpath replaces the rpath in the loader's search; the ignored rpath must
// not become a dependency search directory.
func TestInspectRunpathPresent__IgnoresRpath(t *testing.T) {
	t.Setenv("LD_LIBRARY_PATH", "")
	dir := t.TempDir()
	loader := covWriteELF(t, filepath.Join(dir, "loader"), elfFixture("", nil, "", true))
	rpathDir, runpathDir := filepath.Join(dir, "rpath"), filepath.Join(dir, "runpath")
	for _, sub := range []string{rpathDir, runpathDir} {
		if err := os.Mkdir(sub, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rpathDep := covWriteELF(t, filepath.Join(rpathDir, "libdep.so"), elfFixture("", nil, "", true))
	onlyRpath := covWriteELF(t, filepath.Join(dir, "only-rpath"), covELF64Paths(t, loader,
		[]string{"libdep.so"}, []string{"$ORIGIN/rpath"}, []string{"$ORIGIN/runpath"}))
	if _, err := New([]string{onlyRpath}); err == nil || !strings.Contains(err.Error(), "libdep.so") {
		t.Fatalf("rpath-only dependency was resolved despite a runpath: %v", err)
	}

	runpathDep := covWriteELF(t, filepath.Join(runpathDir, "libdep.so"), elfFixture("", nil, "", true))
	program := covWriteELF(t, filepath.Join(dir, "program"), covELF64Paths(t, loader,
		[]string{"libdep.so"}, []string{"$ORIGIN/rpath"}, []string{"$ORIGIN/runpath"}))

	p, err := New([]string{program})
	if err != nil {
		t.Fatalf("compile policy: %v", err)
	}
	runtime := covRuntimeSet(p)
	if !runtime[runpathDep] {
		t.Errorf("runpath dependency missing: %v", p.RuntimePaths())
	}
	if runtime[canonicalPolicyFile(t, rpathDep)] || runtime[rpathDep] {
		t.Errorf("rpath directory was searched even though a runpath exists: %v", p.RuntimePaths())
	}
}

// A musl loader reads /etc/<loader>.path; when that file is absent the
// documented fallback directories are searched, and the glibc cache is not a
// dependency at all.
func TestInspectMuslLoader__UsesFallbackDirectories(t *testing.T) {
	t.Setenv("LD_LIBRARY_PATH", "")
	dir := t.TempDir()
	loaderName := "ld-musl-" + strings.ReplaceAll(filepath.Base(dir), "/", "") + ".so.1"
	loader := covWriteELF(t, filepath.Join(dir, loaderName), elfFixture("", nil, "", true))
	dep := covWriteELF(t, filepath.Join(dir, "libdep.so"), elfFixture("", nil, "", true))
	program := covWriteELF(t, filepath.Join(dir, "program"), covELF64Paths(t, loader, []string{"libdep.so"}, nil, []string{"$ORIGIN"}))
	p, err := New([]string{program})
	if err != nil {
		t.Fatalf("compile musl policy: %v", err)
	}
	runtime := covRuntimeSet(p)
	if !runtime[loader] || !runtime[dep] {
		t.Fatalf("musl runtime = %v", p.RuntimePaths())
	}
	if runtime["/etc/ld.so.cache"] {
		t.Fatalf("musl policy consulted the glibc cache: %v", p.RuntimePaths())
	}
}

// A missing interpreter is an error: the runtime closure cannot be completed.
func TestInspectDanglingLoader__Fails(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing-loader")
	program := covWriteELF(t, filepath.Join(dir, "program"), covELF64Paths(t, missing, nil, nil, nil))
	if _, err := New([]string{program}); err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Fatalf("error = %v, want a missing-loader error", err)
	}
}

// A loader whose own first bytes are a broken shebang cannot be inspected;
// that error is the program's error too.
func TestInspectLoaderWithBrokenShebang__Fails(t *testing.T) {
	dir := t.TempDir()
	loader := filepath.Join(dir, "loader")
	if err := os.WriteFile(loader, []byte("#!relative/interp\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	program := covWriteELF(t, filepath.Join(dir, "program"), covELF64Paths(t, loader, nil, nil, nil))
	if _, err := New([]string{program}); err == nil || !strings.Contains(err.Error(), "not absolute") {
		t.Fatalf("error = %v", err)
	}
}

// A script that names itself as its interpreter is a cycle; resolving it
// would recurse without end.
func TestInspectRecursiveShebang__Rejected(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "script")
	if err := os.WriteFile(script, []byte("#!"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := New([]string{script}); err == nil || !strings.Contains(err.Error(), "recursive shebang") {
		t.Fatalf("error = %v", err)
	}
}

// A nested script whose interpreter does not exist fails at the inner hop and
// reports the path the outer script could not satisfy.
func TestInspectNestedScriptWithMissingInterpreter__Fails(t *testing.T) {
	dir := t.TempDir()
	middle := filepath.Join(dir, "middle")
	if err := os.WriteFile(middle, []byte("#!/nonexistent-cov-interpreter\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	top := filepath.Join(dir, "top")
	if err := os.WriteFile(top, []byte("#!"+middle+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := New([]string{top}); err == nil || !strings.Contains(err.Error(), "nonexistent-cov-interpreter") {
		t.Fatalf("error = %v", err)
	}
}

// An env shebang that cannot be parsed and an env command that does not exist
// are both construction failures.
func TestInspectEnvShebangErrors__Rejected(t *testing.T) {
	dir := t.TempDir()
	environment := covWriteELF(t, filepath.Join(dir, "env"), elfFixture("", nil, "", false))
	badSplit := filepath.Join(dir, "bad-split")
	if err := os.WriteFile(badSplit, []byte("#!"+environment+" -S \"unterminated\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := New([]string{badSplit}); err == nil || !strings.Contains(err.Error(), "unterminated env -S") {
		t.Fatalf("split error = %v", err)
	}
	t.Setenv("PATH", dir)
	missingCommand := filepath.Join(dir, "missing-command")
	if err := os.WriteFile(missingCommand, []byte("#!"+environment+" /nonexistent-cov-command\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := New([]string{missingCommand}); err == nil || !strings.Contains(err.Error(), "nonexistent-cov-command") {
		t.Fatalf("missing command error = %v", err)
	}
}

// Search path values in the image and in the environment are validated the
// same way; a relative one cannot name a fixed host asset.
func TestInspectSearchPathValueErrors__Rejected(t *testing.T) {
	cases := []struct {
		name    string
		program []byte
		env     string
		want    string
	}{
		{
			name:    "rpath",
			program: covELF64Paths(t, "", []string{"libdep.so"}, []string{"relative/dir"}, nil),
			want:    "cannot be resolved",
		},
		{
			name:    "runpath",
			program: covELF64Paths(t, "", []string{"libdep.so"}, []string{"$ORIGIN"}, []string{"relative/dir"}),
			want:    "cannot be resolved",
		},
		{
			name:    "environment",
			program: covELF64Paths(t, "", []string{"libdep.so"}, nil, nil),
			env:     "relative/dir",
			want:    "cannot be resolved",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("LD_LIBRARY_PATH", c.env)
			dir := t.TempDir()
			path := covWriteELF(t, filepath.Join(dir, "program"), c.program)
			if _, err := New([]string{path}); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error = %v, want it to mention %q", err, c.want)
			}
		})
	}
}

// A needed library that is not on the search path is named in the error, so
// a missing dependency is actionable rather than a generic failure.
func TestInspectMissingNeededLibrary__NamesDependency(t *testing.T) {
	t.Setenv("LD_LIBRARY_PATH", "")
	dir := t.TempDir()
	program := covWriteELF(t, filepath.Join(dir, "program"), covELF64Paths(t, "", []string{"libcovmissing.so"}, nil, nil))
	if _, err := New([]string{program}); err == nil || !strings.Contains(err.Error(), `needs "libcovmissing.so"`) {
		t.Fatalf("error = %v", err)
	}
}

// A resolved library that itself cannot be inspected makes the top-level
// dependency resolution fail with the nested cause.
func TestInspectNestedLibraryError__Propagates(t *testing.T) {
	t.Setenv("LD_LIBRARY_PATH", "")
	dir := t.TempDir()

	covWriteELF(t, filepath.Join(dir, "libouter.so"), covELF64Paths(t, "", []string{"libinner-missing.so"}, nil, nil))
	program := covWriteELF(t, filepath.Join(dir, "program"), covELF64Paths(t, "", []string{"libouter.so"}, nil, []string{"$ORIGIN"}))
	if _, err := New([]string{program}); err == nil || !strings.Contains(err.Error(), "libinner-missing.so") {
		t.Fatalf("error = %v", err)
	}

}

// inspect's own input checks: a path that cannot be resolved to an executable
// alias, and a file that cannot be read, are both errors.
func TestInspectInputFailures__ReturnErrors(t *testing.T) {
	c := covResolutionCompiler()
	if err := c.inspect(filepath.Join(t.TempDir(), "absent"), nil, ""); err == nil {
		t.Fatal("missing path accepted")
	}
	if os.Geteuid() == 0 {
		return
	}
	dir := t.TempDir()
	unreadable := filepath.Join(dir, "unreadable")
	if err := os.WriteFile(unreadable, []byte("program"), 0o000); err != nil {
		t.Fatal(err)
	}
	if err := c.inspect(unreadable, nil, ""); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("unreadable file error = %v", err)
	}
}

// A directory walk that cannot descend is a snapshot failure, not a partial
// grant of whatever was listed first.
func TestNewDirectoryWalkFailure__Rejected(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a 0000 directory")
	}
	dir := t.TempDir()
	covPolicyBinary(t, dir, "run", "program")
	closed := filepath.Join(dir, "closed")
	if err := os.Mkdir(closed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
	if _, err := New([]string{dir}); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("walk error = %v", err)
	}
}

// A glob that matched a name which cannot be expanded (a dangling link) is an
// error: the match list is not a licence to skip a configured entry.
func TestNewGlobMatchThatCannotBeExpanded__Rejected(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, "gone"), filepath.Join(dir, "run-dangling")); err != nil {
		t.Fatal(err)
	}
	if _, err := New([]string{filepath.Join(dir, "run-*")}); err == nil || !strings.Contains(err.Error(), "local allow path") {
		t.Fatalf("error = %v", err)
	}
}

// The selected entry program is compiled with the rest of the policy, so an
// archive-producing mode still has its interpreter and libraries.
func TestNewEnvironmentShebangWithSplitString__Compiled(t *testing.T) {
	dir := t.TempDir()
	environment := covWriteELF(t, filepath.Join(dir, "env"), elfFixture("", nil, "", false))
	command := covWriteELF(t, filepath.Join(dir, "taskcmd"), elfFixture("", nil, "", true))
	t.Setenv("PATH", dir)
	script := filepath.Join(dir, "script")
	if err := os.WriteFile(script, []byte("#!"+environment+" --split-string=taskcmd --mode\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	p, err := New([]string{script})
	if err != nil {
		t.Fatal(err)
	}
	interpreter, args, ok := p.EnvInterpreterFor(script)
	if !ok || interpreter != canonicalPolicyFile(t, command) || !reflect.DeepEqual(args, []string{"taskcmd", "--mode"}) {
		t.Fatalf("env interpreter = %q %v, %v", interpreter, args, ok)
	}
}

// Sorting keeps runtime paths deterministic, which makes the compiled policy
// reproducible for tests and logs.
func TestRuntimePathsSorted__AscendingOrder(t *testing.T) {
	dir := t.TempDir()
	a := covWriteELF(t, filepath.Join(dir, "a.so"), elfFixture("", nil, "", true))
	b := covWriteELF(t, filepath.Join(dir, "b.so"), elfFixture("", nil, "", true))
	program := covWriteELF(t, filepath.Join(dir, "program"), covELF64Paths(t, "", []string{"liba.so", "libb.so"}, nil, []string{"$ORIGIN"}))
	if err := os.Rename(a, filepath.Join(dir, "liba.so")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(b, filepath.Join(dir, "libb.so")); err != nil {
		t.Fatal(err)
	}
	p, err := New([]string{program})
	if err != nil {
		t.Fatal(err)
	}
	if !sort.StringsAreSorted(p.RuntimePaths()) {
		t.Fatalf("runtime paths are not sorted: %v", p.RuntimePaths())
	}
}
