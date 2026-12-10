package policy

import (
	"encoding/binary"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const (
	covOldMagic    = "ld.so-1.7.0"
	covModernMagic = "glibc-ld.so.cache1.1"
)

// covOldCache builds an ld.so-1.7.0 cache: 12-byte entries whose string
// offsets are relative to the string table that follows the entries.
func covOldCache(t *testing.T, entries [][2]string) []byte {
	t.Helper()
	const header, width = 16, 12
	stringsData := []byte{0}
	offsets := make([][2]uint32, len(entries))
	for i, entry := range entries {
		offsets[i][0] = uint32(len(stringsData))
		stringsData = append(stringsData, entry[0]...)
		stringsData = append(stringsData, 0)
		offsets[i][1] = uint32(len(stringsData))
		stringsData = append(stringsData, entry[1]...)
		stringsData = append(stringsData, 0)
	}
	stringsAt := header + width*len(entries)
	data := make([]byte, stringsAt+len(stringsData))
	copy(data, covOldMagic)
	binary.NativeEndian.PutUint32(data[12:], uint32(len(entries)))
	for i, offset := range offsets {
		entry := data[header+width*i:]
		binary.NativeEndian.PutUint32(entry[4:], offset[0])
		binary.NativeEndian.PutUint32(entry[8:], offset[1])
	}
	copy(data[stringsAt:], stringsData)
	return data
}

// covModernCache builds a version 1.1 cache with 48-byte header, 24-byte
// entries and file-relative string offsets. orderCode 2 is little endian and
// 3 big endian, matching the header's flag byte.
func covModernCache(t *testing.T, order binary.ByteOrder, orderCode byte, entries [][2]string) []byte {
	t.Helper()
	const header, width = 48, 24
	stringsAt := header + width*len(entries)
	stringsData := []byte{0}
	offsets := make([][2]uint32, len(entries))
	for i, entry := range entries {
		offsets[i][0] = uint32(stringsAt + len(stringsData))
		stringsData = append(stringsData, entry[0]...)
		stringsData = append(stringsData, 0)
		offsets[i][1] = uint32(stringsAt + len(stringsData))
		stringsData = append(stringsData, entry[1]...)
		stringsData = append(stringsData, 0)
	}
	data := make([]byte, stringsAt+len(stringsData))
	copy(data, covModernMagic)
	order.PutUint32(data[20:], uint32(len(entries)))
	order.PutUint32(data[24:], uint32(len(stringsData)))
	data[28] = orderCode
	for i, offset := range offsets {
		entry := data[header+width*i:]
		order.PutUint32(entry[4:], offset[0])
		order.PutUint32(entry[8:], offset[1])
	}
	copy(data[stringsAt:], stringsData)
	return data
}

// Both on-disk layouts name a soname and a concrete file; the compiler uses
// the first as the DT_NEEDED key and the second as the asset it grants.
func TestParseLoaderCacheBothFormats__MapSonameToFiles(t *testing.T) {
	old := covOldCache(t, [][2]string{{"libfoo.so", "/usr/lib/libfoo.so"}})
	got, err := parseLoaderCache(old)
	if err != nil {
		t.Fatalf("old format: %v", err)
	}
	if !reflect.DeepEqual(got, map[string][]string{"libfoo.so": {filepath.Clean("/usr/lib/libfoo.so")}}) {
		t.Fatalf("old format = %v", got)
	}

	little := covModernCache(t, binary.LittleEndian, 2, [][2]string{{"libbar.so", "/opt/lib/libbar.so"}})
	got, err = parseLoaderCache(little)
	if err != nil {
		t.Fatalf("little-endian format: %v", err)
	}
	if len(got["libbar.so"]) != 1 || got["libbar.so"][0] != "/opt/lib/libbar.so" {
		t.Fatalf("little-endian format = %v", got)
	}

	big := covModernCache(t, binary.BigEndian, 3, [][2]string{{"libbaz.so", "/opt/lib/libbaz.so"}})
	got, err = parseLoaderCache(big)
	if err != nil {
		t.Fatalf("big-endian format: %v", err)
	}
	if len(got["libbaz.so"]) != 1 || got["libbaz.so"][0] != "/opt/lib/libbaz.so" {
		t.Fatalf("big-endian format = %v", got)
	}
}

// An old cache can be followed by an aligned version 1.1 table; the later
// table wins because it is the one the running loader uses.
func TestParseLoaderCacheCompatibilityLayout__ReadsModernTable(t *testing.T) {
	// The compatibility layout puts the modern header exactly where the old
	// string table would start, so the old entry table is the only prefix.
	old := covOldCache(t, [][2]string{{"libold.so", "/usr/lib/libold.so"}})[:28]
	aligned := (len(old) + 7) &^ 7
	modern := covModernCache(t, binary.LittleEndian, 2, [][2]string{{"libnew.so", "/usr/lib/libnew.so"}})
	data := append(old, make([]byte, aligned-len(old))...)
	data = append(data, modern...)
	got, err := parseLoaderCache(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["libnew.so"]; !ok {
		t.Fatalf("modern table not read: %v", got)
	}
}

func TestParseLoaderCacheEmptyOldCache__ReturnsEmptyMap(t *testing.T) {
	data := covOldCache(t, nil)
	got, err := parseLoaderCache(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("empty cache = %v", got)
	}
}

// Every malformed cache is refused: a wrong magic, truncated headers, a
// nonsensical entry count, an unsupported byte order, or a string table the
// header does not cover.
func TestParseLoaderCacheMalformed__Rejected(t *testing.T) {
	valid := covModernCache(t, binary.LittleEndian, 2, [][2]string{{"libx.so", "/usr/lib/libx.so"}})
	mutate := func(f func([]byte)) []byte {
		out := append([]byte(nil), valid...)
		f(out)
		return out
	}
	cases := []struct {
		name string
		data []byte
		want string
	}{
		{"unrecognised magic", []byte(strings.Repeat("nope", 6)), "unrecognised cache format"},
		{"truncated old header", []byte(covOldMagic + "ab"), "truncated old header"},
		{
			name: "invalid old entry count",
			data: func() []byte {
				data := []byte(covOldMagic + "\x00")
				data = append(data, make([]byte, 4)...)
				binary.NativeEndian.PutUint32(data[12:], 1<<20)
				return data
			}(),
			want: "invalid old entry count",
		},
		{"truncated version header", []byte(covModernMagic), "truncated version 1.1 header"},
		{"invalid byte order", mutate(func(b []byte) { b[28] = 1 }), "invalid cache byte order"},
		{
			name: "invalid entry count",
			data: mutate(func(b []byte) { binary.LittleEndian.PutUint32(b[20:], 1<<20) }),
			want: "invalid version 1.1 entry count",
		},
		{
			name: "truncated string table",
			data: mutate(func(b []byte) { binary.LittleEndian.PutUint32(b[24:], 1<<20) }),
			want: "truncated string table",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := parseLoaderCache(c.data); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error = %v, want it to mention %q", err, c.want)
			}
		})
	}
}

// Entry offsets are validated rather than trusted: an offset outside the
// string table, a missing NUL, an empty name, or a relative file name would
// otherwise create a runtime asset that cannot be read.
func TestParseLoaderCacheInvalidEntries__Rejected(t *testing.T) {
	valid := covModernCache(t, binary.LittleEndian, 2, [][2]string{{"libx.so", "/usr/lib/libx.so"}})
	entriesAt := 48
	cases := []struct {
		name string
		data []byte
	}{
		{"name offset outside", func() []byte {
			data := append([]byte(nil), valid...)
			binary.LittleEndian.PutUint32(data[entriesAt+4:], 1<<20)
			return data
		}()},
		{"file offset outside", func() []byte {
			data := append([]byte(nil), valid...)
			binary.LittleEndian.PutUint32(data[entriesAt+8:], 1<<20)
			return data
		}()},
		{"empty name", func() []byte {
			// Point the name at the NUL that starts the string table.
			data := append([]byte(nil), valid...)
			binary.LittleEndian.PutUint32(data[entriesAt+4:], 48+24)
			return data
		}()},
		{"relative file", func() []byte {
			// Rebuild with a relative file name.
			return covModernCache(t, binary.LittleEndian, 2, [][2]string{{"libx.so", "usr/lib/libx.so"}})
		}()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := parseLoaderCache(c.data); err == nil || !strings.Contains(err.Error(), "invalid cache string offset") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

// A string that runs to the end of the table has no terminator; accepting it
// would splice neighbouring data into a file name.
func TestParseLoaderCacheUnterminatedString__Rejected(t *testing.T) {
	data := covModernCache(t, binary.LittleEndian, 2, [][2]string{{"libx.so", "/usr/lib/libx.so"}})
	// Drop the final NUL and the table's declared length so the size check
	// passes: what is left is a name that runs to the end of the table.
	data = data[:len(data)-1]
	binary.LittleEndian.PutUint32(data[24:], binary.LittleEndian.Uint32(data[24:])-1)
	if _, err := parseLoaderCache(data); err == nil || !strings.Contains(err.Error(), "invalid cache string offset") {
		t.Fatalf("error = %v", err)
	}
}
