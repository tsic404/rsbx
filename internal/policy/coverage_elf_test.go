package policy

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// covSegment is one program header plus the bytes its file range covers. size
// overrides the header's file size when it must span the whole built file.
type covSegment struct {
	typ   elf.ProgType
	off   uint64
	vaddr uint64
	body  []byte
	size  uint64
}

// covELFFile builds a metadata-only ELF file with program headers and no
// section table, which is what a stripped runtime binary looks like.
func covELFFile(t *testing.T, class elf.Class, data elf.Data, machine elf.Machine, segs []covSegment) []byte {
	t.Helper()
	var order binary.ByteOrder = binary.LittleEndian
	if data == elf.ELFDATA2MSB {
		order = binary.BigEndian
	}
	ehsize, phentsize := 64, 56
	if class == elf.ELFCLASS32 {
		ehsize, phentsize = 52, 32
	}
	size := ehsize + phentsize*len(segs)
	for _, seg := range segs {
		end := int(seg.off) + len(seg.body)
		if int(seg.size) > len(seg.body) {
			end = int(seg.off) + int(seg.size)
		}
		if end > size {
			size = end
		}
	}
	file := make([]byte, size)
	copy(file, []byte{0x7f, 'E', 'L', 'F'})
	file[4] = byte(class)
	file[5] = byte(data)
	file[6] = 1
	order.PutUint16(file[16:], uint16(elf.ET_EXEC))
	order.PutUint16(file[18:], uint16(machine))
	order.PutUint32(file[20:], 1)
	if class == elf.ELFCLASS64 {
		order.PutUint64(file[32:], uint64(ehsize))
		order.PutUint16(file[52:], uint16(ehsize))
		order.PutUint16(file[54:], uint16(phentsize))
		order.PutUint16(file[56:], uint16(len(segs)))
	} else {
		order.PutUint32(file[28:], uint32(ehsize))
		order.PutUint16(file[40:], uint16(ehsize))
		order.PutUint16(file[42:], uint16(phentsize))
		order.PutUint16(file[44:], uint16(len(segs)))
	}
	for i, seg := range segs {
		p := file[ehsize+i*phentsize:]
		filesz := uint64(len(seg.body))
		if seg.size > filesz {
			filesz = seg.size
		}
		if class == elf.ELFCLASS64 {
			order.PutUint32(p, uint32(seg.typ))
			order.PutUint32(p[4:], uint32(elf.PF_R))
			order.PutUint64(p[8:], seg.off)
			order.PutUint64(p[16:], seg.vaddr)
			order.PutUint64(p[24:], seg.vaddr)
			order.PutUint64(p[32:], filesz)
			order.PutUint64(p[40:], filesz)
			order.PutUint64(p[48:], 1)
		} else {
			order.PutUint32(p, uint32(seg.typ))
			order.PutUint32(p[4:], uint32(seg.off))
			order.PutUint32(p[8:], uint32(seg.vaddr))
			order.PutUint32(p[12:], uint32(seg.vaddr))
			order.PutUint32(p[16:], uint32(filesz))
			order.PutUint32(p[20:], uint32(filesz))
			order.PutUint32(p[24:], uint32(elf.PF_R))
			order.PutUint32(p[28:], 1)
		}
		copy(file[seg.off:], seg.body)
	}
	return file
}

func covDynamic(class elf.Class, order binary.ByteOrder, entries [][2]uint64) []byte {
	width := 16
	if class == elf.ELFCLASS32 {
		width = 8
	}
	var out []byte
	for _, entry := range entries {
		var b [16]byte
		if width == 16 {
			order.PutUint64(b[:], entry[0])
			order.PutUint64(b[8:], entry[1])
		} else {
			order.PutUint32(b[:], uint32(entry[0]))
			order.PutUint32(b[4:], uint32(entry[1]))
		}
		out = append(out, b[:width]...)
	}
	return out
}

// covELF32Dynamic lays out a 32-bit image with a dynamic segment and a load
// segment that backs a string table of the requested names. extra lets a test
// add program headers the loader-search loop has to skip.
func covELF32Dynamic(t *testing.T, data elf.Data, needed, rpath, runpath []string, flags1 uint64, extra func(stringsOffset uint64) []covSegment) []byte {
	t.Helper()
	var order binary.ByteOrder = binary.LittleEndian
	if data == elf.ELFDATA2MSB {
		order = binary.BigEndian
	}
	const dynamicOff = 512
	stringsData := []byte{0}
	addString := func(text string) uint64 {
		offset := uint64(len(stringsData))
		stringsData = append(stringsData, text...)
		stringsData = append(stringsData, 0)
		return offset
	}
	var neededOffsets, rpathOffsets, runpathOffsets []uint64
	for _, name := range needed {
		neededOffsets = append(neededOffsets, addString(name))
	}
	for _, path := range rpath {
		rpathOffsets = append(rpathOffsets, addString(path))
	}
	for _, path := range runpath {
		runpathOffsets = append(runpathOffsets, addString(path))
	}
	count := 2 + len(neededOffsets) + len(rpathOffsets) + len(runpathOffsets) + 1
	if flags1 != 0 {
		count++
	}
	stringsOff := uint64(dynamicOff + 8*count)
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
	if flags1 != 0 {
		entries = append(entries, [2]uint64{uint64(elf.DT_FLAGS_1), flags1})
	}
	entries = append(entries, [2]uint64{uint64(elf.DT_NULL), 0})
	segs := []covSegment{{typ: elf.PT_DYNAMIC, off: dynamicOff, body: covDynamic(elf.ELFCLASS32, order, entries)}}
	if extra != nil {
		segs = append(segs, extra(stringsOff)...)
	}
	loadSize := stringsOff + uint64(len(stringsData))
	segs = append(segs, covSegment{typ: elf.PT_LOAD, off: 0, vaddr: 0, size: loadSize})
	file := covELFFile(t, elf.ELFCLASS32, data, elf.EM_386, segs)
	if int(loadSize) > len(file) {
		file = append(file, make([]byte, int(loadSize)-len(file))...)
	}
	copy(file[stringsOff:], stringsData)
	return file
}

func covOpenELF(t *testing.T, data []byte) *elf.File {
	t.Helper()
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	return f
}

// 32-bit dynamic tags use 8-byte entries and 32-bit offsets; a stripped i686
// binary still has to yield its needed libraries, rpath and flags while
// skipping program headers that do not back the string table.
func TestReadDynamicImage32Bit__ReadsNeededRpathAndFlags(t *testing.T) {
	data := covELF32Dynamic(t, elf.ELFDATA2LSB, []string{"libdep.so"}, []string{"$ORIGIN/lib"}, nil, uint64(elf.DF_1_NODEFLIB), func(stringsOffset uint64) []covSegment {
		return []covSegment{
			{typ: elf.PT_NOTE, off: 200, body: []byte("note")},
			{typ: elf.PT_LOAD, off: 0, vaddr: 1 << 40, size: 4096},
		}
	})
	image := &elfImage{}
	if err := readDynamicImage(covOpenELF(t, data), image); err != nil {
		t.Fatal(err)
	}
	if len(image.needed) != 1 || image.needed[0] != "libdep.so" {
		t.Errorf("needed = %v", image.needed)
	}
	if len(image.rpath) != 1 || image.rpath[0] != "$ORIGIN/lib" {
		t.Errorf("rpath = %v", image.rpath)
	}
	if image.flags1&uint64(elf.DF_1_NODEFLIB) == 0 {
		t.Errorf("flags1 = %#x", image.flags1)
	}
}

// The parser reads the file's own byte order rather than assuming the host's.
func TestReadDynamicImageBigEndian__ReadsRunpath(t *testing.T) {
	data := covELF32Dynamic(t, elf.ELFDATA2MSB, nil, nil, []string{"$ORIGIN/run"}, 0, nil)
	image := &elfImage{}
	if err := readDynamicImage(covOpenELF(t, data), image); err != nil {
		t.Fatal(err)
	}
	if len(image.runpath) != 1 || image.runpath[0] != "$ORIGIN/run" {
		t.Errorf("runpath = %v", image.runpath)
	}
}

// A dynamic segment with no library names is a complete answer: there is
// nothing to resolve and no string table to demand.
func TestReadDynamicImageWithoutNeeded__ReturnsNilEarly(t *testing.T) {
	noDynamic := elfFixture("", nil, "", false)
	if err := readDynamicImage(covOpenELF(t, noDynamic), &elfImage{}); err != nil {
		t.Fatalf("segment-less image: %v", err)
	}
	data := covELFFile(t, elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_X86_64, []covSegment{
		{typ: elf.PT_DYNAMIC, off: 512, body: covDynamic(elf.ELFCLASS64, binary.LittleEndian, [][2]uint64{
			{uint64(elf.DT_STRTAB), 4096},
			{uint64(elf.DT_STRSZ), 4},
			{uint64(elf.DT_NULL), 0},
		})},
	})
	image := &elfImage{}
	if err := readDynamicImage(covOpenELF(t, data), image); err != nil {
		t.Fatal(err)
	}
	if image.needed != nil || image.rpath != nil || image.runpath != nil {
		t.Fatalf("image = %+v", image)
	}
}

// Malformed dynamic metadata is refused instead of being interpreted: a bad
// size, a missing terminator, or a string table the load segments do not back.
func TestReadDynamicImageMalformed__Rejected(t *testing.T) {
	dynamic := func(entries ...[2]uint64) []covSegment {
		return []covSegment{
			{typ: elf.PT_DYNAMIC, off: 512, body: covDynamic(elf.ELFCLASS64, binary.LittleEndian, entries)},
			{typ: elf.PT_LOAD, off: 0, vaddr: 0, size: 4096},
		}
	}
	cases := []struct {
		name string
		segs []covSegment
		want string
	}{
		{
			name: "invalid segment size",
			segs: []covSegment{{typ: elf.PT_DYNAMIC, off: 512, body: make([]byte, 7)}},
			want: "invalid ELF dynamic segment size",
		},
		{
			name: "unterminated table",
			segs: dynamic([2]uint64{uint64(elf.DT_STRTAB), 0}),
			want: "unterminated ELF dynamic segment",
		},
		{
			name: "string table not backed",
			segs: dynamic(
				[2]uint64{uint64(elf.DT_STRTAB), 4096},
				[2]uint64{uint64(elf.DT_STRSZ), 4},
				[2]uint64{uint64(elf.DT_NEEDED), 0},
				[2]uint64{uint64(elf.DT_NULL), 0},
			),
			want: "not backed by a load segment",
		},
		{
			name: "offset outside table",
			segs: dynamic(
				[2]uint64{uint64(elf.DT_STRTAB), 300},
				[2]uint64{uint64(elf.DT_STRSZ), 2},
				[2]uint64{uint64(elf.DT_NEEDED), 9},
				[2]uint64{uint64(elf.DT_NULL), 0},
			),
			want: "outside its table",
		},
		{
			name: "unterminated string",
			segs: dynamic(
				[2]uint64{uint64(elf.DT_STRTAB), 300},
				[2]uint64{uint64(elf.DT_STRSZ), 4},
				[2]uint64{uint64(elf.DT_NEEDED), 0},
				[2]uint64{uint64(elf.DT_NULL), 0},
			),
			want: "unterminated ELF dynamic string",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			data := covELFFile(t, elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_X86_64, c.segs)
			if c.name == "unterminated string" {
				// The load segment is zero-filled at 300, which contains NUL
				// bytes; write a run without one so the error is reachable.
				copy(data[300:], []byte("abcd"))
			}
			err := readDynamicImage(covOpenELF(t, data), &elfImage{})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error = %v, want it to mention %q", err, c.want)
			}
		})
	}
	// A segment whose size doesn't fit a 32-bit entry is rejected the same way.
	data32 := covELFFile(t, elf.ELFCLASS32, elf.ELFDATA2LSB, elf.EM_386, []covSegment{
		{typ: elf.PT_DYNAMIC, off: 512, body: make([]byte, 7)},
	})
	if err := readDynamicImage(covOpenELF(t, data32), &elfImage{}); err == nil || !strings.Contains(err.Error(), "invalid ELF dynamic segment size") {
		t.Errorf("32-bit size error = %v", err)
	}
}

// rpath and runpath are decoded with the same bounds checks as needed names;
// a bad offset in either list is an error, not an ignored path.
func TestReadDynamicImageSearchPathErrors__Rejected(t *testing.T) {
	cases := []struct {
		name    string
		entries [][2]uint64
	}{
		{
			name: "rpath",
			entries: [][2]uint64{
				{uint64(elf.DT_STRTAB), 300},
				{uint64(elf.DT_STRSZ), 3},
				{uint64(elf.DT_NEEDED), 1},
				{uint64(elf.DT_RPATH), 40},
				{uint64(elf.DT_NULL), 0},
			},
		},
		{
			name: "runpath",
			entries: [][2]uint64{
				{uint64(elf.DT_STRTAB), 300},
				{uint64(elf.DT_STRSZ), 3},
				{uint64(elf.DT_NEEDED), 1},
				{uint64(elf.DT_RPATH), 2},
				{uint64(elf.DT_RUNPATH), 40},
				{uint64(elf.DT_NULL), 0},
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			data := covELFFile(t, elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_X86_64, []covSegment{
				{typ: elf.PT_DYNAMIC, off: 512, body: covDynamic(elf.ELFCLASS64, binary.LittleEndian, c.entries)},
				{typ: elf.PT_LOAD, off: 0, vaddr: 0, size: 4096},
			})
			copy(data[300:], []byte{0, 'x', 0})
			if err := readDynamicImage(covOpenELF(t, data), &elfImage{}); err == nil || !strings.Contains(err.Error(), "outside its table") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

// readImage classifies a file by its first bytes; a plain file is a complete
// image with no interpreter, and an unreadable file is an error.
func TestReadImagePlainAndUnreadableFiles__Classified(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("program"), 0o755); err != nil {
		t.Fatal(err)
	}
	image, err := readImage(plain)
	if err != nil {
		t.Fatal(err)
	}
	if image.script != nil || image.loader != "" || image.machine != 0 {
		t.Fatalf("plain file image = %+v", image)
	}
	if _, err := readImage(filepath.Join(dir, "absent")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file error = %v", err)
	}
	if _, err := readImage(dir); err == nil {
		t.Fatal("a directory was read as an image")
	}
	short := filepath.Join(dir, "short")
	if err := os.WriteFile(short, []byte{0x7f, 'E'}, 0o755); err != nil {
		t.Fatal(err)
	}
	if image, err := readImage(short); err != nil || image.script != nil {
		t.Fatalf("short file = %+v, %v", image, err)
	}
}

func TestReadImageShebang__ParsesSpellingArgumentsAndLimits(t *testing.T) {
	dir := t.TempDir()
	withArgs := filepath.Join(dir, "args")
	if err := os.WriteFile(withArgs, []byte("#! /bin/interp\t-x \n"), 0o755); err != nil {
		t.Fatal(err)
	}
	image, err := readImage(withArgs)
	if err != nil {
		t.Fatal(err)
	}
	if image.script == nil || image.script.path != "/bin/interp" || len(image.script.args) != 1 || image.script.args[0] != "-x" {
		t.Fatalf("script = %+v", image.script)
	}

	bare := filepath.Join(dir, "bare")
	if err := os.WriteFile(bare, []byte("#!/bin/interp\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	image, err = readImage(bare)
	if err != nil || image.script == nil || image.script.args != nil {
		t.Fatalf("bare script = %+v, %v", image.script, err)
	}

	relative := filepath.Join(dir, "relative")
	if err := os.WriteFile(relative, []byte("#!rel/interp\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := readImage(relative); err == nil || !strings.Contains(err.Error(), "not absolute") {
		t.Fatalf("relative interpreter error = %v", err)
	}

	tooLong := filepath.Join(dir, "long")
	line := append([]byte("#!"), bytes.Repeat([]byte("a"), 254)...)
	if err := os.WriteFile(tooLong, line, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := readImage(tooLong); err == nil || !strings.Contains(err.Error(), "exceeds the kernel limit") {
		t.Fatalf("long shebang error = %v", err)
	}
}

// The ELF interpreter is a kernel dependency; a missing, relative or absurdly
// long spelling is refused before any library is resolved.
func TestReadImageELFInterpreter__Validated(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, segs []covSegment) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, covELFFile(t, elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_X86_64, segs), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	if _, err := readImage(write("zero", []covSegment{{typ: elf.PT_INTERP, off: 512, body: nil}})); err == nil || !strings.Contains(err.Error(), "invalid ELF interpreter length") {
		t.Fatalf("zero-length interpreter error = %v", err)
	}
	if _, err := readImage(write("long", []covSegment{{typ: elf.PT_INTERP, off: 512, body: bytes.Repeat([]byte("/a"), 2049)}})); err == nil || !strings.Contains(err.Error(), "invalid ELF interpreter length") {
		t.Fatalf("long interpreter error = %v", err)
	}
	if _, err := readImage(write("relative", []covSegment{{typ: elf.PT_INTERP, off: 512, body: []byte("lib/ld.so\x00")}})); err == nil || !strings.Contains(err.Error(), "not absolute") {
		t.Fatalf("relative interpreter error = %v", err)
	}
	valid := write("valid", []covSegment{{typ: elf.PT_INTERP, off: 512, body: []byte("/lib/ld.so\x00")}})
	image, err := readImage(valid)
	if err != nil || image.loader != "/lib/ld.so" {
		t.Fatalf("loader = %q, %v", image.loader, err)
	}
}

func TestReadImageInvalidELFHeader__ReturnsParseError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad")
	data := make([]byte, 64)
	copy(data, []byte{0x7f, 'E', 'L', 'F'})
	data[4] = 0 // invalid class
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := readImage(path); err == nil {
		t.Fatal("invalid ELF header accepted")
	}
}

// A dynamic segment that the parser rejects is a readImage error too: the
// image cannot be trusted for dependency discovery.
func TestReadImageDynamicError__Propagates(t *testing.T) {
	data := covELFFile(t, elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_X86_64, []covSegment{
		{typ: elf.PT_DYNAMIC, off: 512, body: make([]byte, 7)},
	})
	path := filepath.Join(t.TempDir(), "bad-dynamic")
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := readImage(path); err == nil || !strings.Contains(err.Error(), "dynamic segment") {
		t.Fatalf("error = %v", err)
	}
}

// covFailingReaderAt serves the fixture until failAt and then reports an I/O
// error, so the parser's read-error branches are reachable without a real
// broken disk.
type covFailingReaderAt struct {
	data   []byte
	failAt int64
}

func (r covFailingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= r.failAt {
		return 0, errors.New("injected read failure")
	}
	if off+int64(len(p)) > r.failAt {
		return bytes.NewReader(r.data).ReadAt(p[:r.failAt-off], off)
	}
	return bytes.NewReader(r.data).ReadAt(p, off)
}

// A dynamic segment that cannot be read is an error, not an empty dependency
// list; treating it as empty would silently drop the program's libraries.
func TestReadDynamicImageSegmentReadFailure__ReturnsError(t *testing.T) {
	data := covELF64Paths(t, "", []string{"libdep.so"}, nil, nil)
	f, err := elf.NewFile(covFailingReaderAt{data: data, failAt: 512})
	if err != nil {
		t.Fatal(err)
	}
	err = readDynamicImage(f, &elfImage{})
	if err == nil || !strings.Contains(err.Error(), "injected read failure") {
		t.Fatalf("error = %v", err)
	}
}

// The string table is read from the load segment; a read error there is
// reported rather than decoded as zero-filled names.
func TestReadDynamicImageStringTableReadFailure__ReturnsError(t *testing.T) {
	data := covELF64Paths(t, "", []string{"libdep.so"}, nil, nil)
	const stringsOff = 512 + 16*4 // header entries: STRTAB, STRSZ, NEEDED, NULL
	f, err := elf.NewFile(covFailingReaderAt{data: data, failAt: stringsOff})
	if err != nil {
		t.Fatal(err)
	}
	err = readDynamicImage(f, &elfImage{})
	if err == nil || !strings.Contains(err.Error(), "injected read failure") {
		t.Fatalf("error = %v", err)
	}
}
