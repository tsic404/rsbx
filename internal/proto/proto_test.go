package proto

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestFrameWriteRead__RoundTripsTypeAndPayload(t *testing.T) {
	var buf bytes.Buffer
	payload := []byte("hello frame")
	if err := WriteFrame(&buf, TStdout, payload); err != nil {
		t.Fatal(err)
	}
	f, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != TStdout || string(f.Payload) != string(payload) {
		t.Fatalf("got %#x %q", f.Type, f.Payload)
	}
}

func TestWriteFrameOversizedPayload__RejectedWithoutBytesWritten(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, TStdout, make([]byte, MaxFrame+1)); err == nil {
		t.Fatal("oversized payload accepted")
	}
	if buf.Len() != 0 {
		t.Fatalf("bytes written before rejection: %d", buf.Len())
	}
}

type frameRecorder struct {
	bytes.Buffer
	writes []int
}

func (recorder *frameRecorder) Write(data []byte) (int, error) {
	recorder.writes = append(recorder.writes, len(data))
	return recorder.Buffer.Write(data)
}

func TestWriteFrameSmallFilesystemPayload__UsesOneCoalescedWrite(t *testing.T) {
	for _, tt := range []struct {
		typ       byte
		size      int
		coalesced bool
	}{
		{TFxReq, smallFSFramePayload, true},
		{TFxResp, smallFSFramePayload, true},
		{TFxResp, smallFSFramePayload + 1, false},
		{TExec, smallFSFramePayload, false},
		{TInvalidate, smallFSFramePayload, false},
	} {
		var recorder frameRecorder
		payload := bytes.Repeat([]byte{0xab}, tt.size)
		if err := WriteFrame(&recorder, tt.typ, payload); err != nil {
			t.Fatal(err)
		}
		if tt.coalesced {
			if len(recorder.writes) != 1 || recorder.writes[0] != tt.size+5 {
				t.Fatalf("type %#x size %d: write lengths %v, want one frame write", tt.typ, tt.size, recorder.writes)
			}
		} else if len(recorder.writes) != 2 || recorder.writes[0] != 5 || recorder.writes[1] != tt.size {
			t.Fatalf("type %#x size %d: write lengths %v, want separate header and payload", tt.typ, tt.size, recorder.writes)
		}
		frame, err := ReadFrame(&recorder)
		if err != nil || frame.Type != tt.typ || !bytes.Equal(frame.Payload, payload) || recorder.Len() != 0 {
			t.Fatalf("type %#x size %d: frame changed or did not round-trip: %v", tt.typ, tt.size, err)
		}
	}
}

type shortFrameWriter struct{}

func (shortFrameWriter) Write(data []byte) (int, error) { return len(data) - 1, nil }

func TestWriteFrameShortWriter__ReturnsShortWriteError(t *testing.T) {
	if err := WriteFrame(shortFrameWriter{}, TFxResp, []byte("reply")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("WriteFrame error = %v, want short write", err)
	}
}

func TestExecReqEncodeDecode__RoundTripsFields(t *testing.T) {
	in := &ExecReq{
		Target: "/bin/ls",
		Argv:   []string{"/bin/ls", "-l", "/"},
		Env:    []string{"A=1", "B=2"},
		Dir:    "/proj",
		TTY:    true,
		Rows:   40, Cols: 120,
		Termios: []byte{0xde, 0xad, 0xbe, 0xef},
	}
	got, err := DecodeExecReq(in.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if got.Target != in.Target || got.Dir != in.Dir || got.Rows != 40 || !got.TTY || len(got.Argv) != 3 || got.Argv[2] != "/" {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	if string(got.Termios) != string(in.Termios) {
		t.Fatalf("terminal mode = %x, want %x", got.Termios, in.Termios)
	}
}

func TestFxRespDecode__RoundTripsEveryKind(t *testing.T) {
	cases := []*FxResp{
		{ID: 1, Kind: KData, Data: []byte("body"), Count: 4},
		{ID: 2, Kind: KDir, Ents: []DirEntry{{Name: "a", Mode: SIFREG}, {Name: "b", Mode: SIFDIR}}},
		{ID: 3, Kind: KErr, Err: "no such file"},
		{ID: 4, Kind: KLink, Data: []byte("target")},
		{ID: 5, Kind: KStat, Attr: Attr{Mode: SIFDIR | 0o755, Ino: 42}},
		{ID: 6, Kind: KStatfs, Statfs: Statfs{Bsize: 4096, Frsize: 65536, Blocks: 99, Bfree: 50, Bavail: 40, Files: 30, Ffree: 20, Namelen: 255}},
	}
	for _, want := range cases {
		got, err := DecodeFxResp(want.Encode())
		if err != nil {
			t.Fatalf("kind %d: %v", want.Kind, err)
		}
		if got.ID != want.ID || got.Kind != want.Kind {
			t.Fatalf("kind %d: got id=%d kind=%d", want.Kind, got.ID, got.Kind)
		}
		if want.Kind == KData && string(got.Data) != "body" {
			t.Errorf("data body lost: %q", got.Data)
		}
		if want.Kind == KDir && len(got.Ents) != 2 {
			t.Errorf("entries lost: %d", len(got.Ents))
		}
		if want.Kind == KErr && got.Err != "no such file" {
			t.Errorf("error text lost: %q", got.Err)
		}
		if want.Kind == KStatfs && got.Statfs != want.Statfs {
			t.Errorf("capacity lost: %+v, want %+v", got.Statfs, want.Statfs)
		}
	}
}

func TestFxStatfs__RoundTripsRequestPathAndCapacityFields(t *testing.T) {
	req := &FxReq{ID: 31, Op: FxStatfs, Path: "/data"}
	gotReq, err := DecodeFxReq(req.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if gotReq.Op != FxStatfs || gotReq.Path != "/data" {
		t.Fatalf("request lost: %+v", gotReq)
	}

	want := Statfs{
		Bsize: 4096, Frsize: 65536,
		Blocks: 1<<40 + 3, Bfree: 1<<39 + 5, Bavail: 1<<38 + 7,
		Files: 1<<30 + 11, Ffree: 1<<29 + 13, Namelen: 143,
	}
	resp := &FxResp{ID: 31, Kind: KStatfs, Statfs: want}
	got, err := DecodeFxResp(resp.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != 31 || got.Kind != KStatfs || got.Statfs != want {
		t.Fatalf("capacity fields lost: %+v, want %+v", got.Statfs, want)
	}
}

func TestFxReqEncodeDecode__RoundTripsFieldsAndOptionalLock(t *testing.T) {
	in := &FxReq{
		ID:     7,
		Op:     FxPwrite,
		Path:   "/proj/a.txt",
		Arg:    "",
		Data:   []byte{1, 2, 3},
		Handle: 0xdeadbeef,
		Offset: -1 << 33,
		Size:   MaxIO,
		Flags:  0o1002, // O_CREAT|O_RDWR
		Mode:   0o600,
		Owner:  1 << 40,
	}
	in.Lock = &LockInfo{Typ: 1, Start: 5, End: 1 << 32, Pid: 999}
	got, err := DecodeFxReq(in.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if got.Handle != in.Handle || got.Offset != in.Offset || got.Size != in.Size ||
		got.Flags != in.Flags || got.Mode != in.Mode || got.Owner != in.Owner {
		t.Fatalf("numeric fields lost: %+v", got)
	}
	if got.Path != in.Path || string(got.Data) != string(in.Data) {
		t.Fatalf("path/data lost: %+v", got)
	}
	if got.Lock == nil || *got.Lock != *in.Lock {
		t.Fatalf("lock lost: %+v", got.Lock)
	}
	in.Lock = nil
	got, err = DecodeFxReq(in.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if got.Lock != nil {
		t.Fatalf("absent lock decoded as present: %+v", got.Lock)
	}
}

func TestFxRespEncodeDecode__RoundTripsFieldsAndOptionalLock(t *testing.T) {
	in := &FxResp{
		ID:     9,
		Kind:   KHandle,
		Attr:   Attr{Mode: SIFREG | 0o644, Size: 8, Mtime: 100, MtimeNsec: 7, Ctime: 101, CtimeNsec: 9, Atime: 102, AtimeNsec: 11, Ino: 5, Dev: 1 << 20, UID: 2, GID: 3, Nlink: 4},
		Handle: 1 << 50,
	}
	got, err := DecodeFxResp(in.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if got.Handle != in.Handle {
		t.Fatalf("handle lost: %d", got.Handle)
	}
	if got.Attr != in.Attr {
		t.Fatalf("attr lost: %+v", got.Attr)
	}

	in = &FxResp{ID: 10, Kind: KData, Data: []byte("chunk"), Count: 5, Handle: 3}
	got, err = DecodeFxResp(in.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Data) != "chunk" || got.Count != 5 || got.Handle != 3 {
		t.Fatalf("KData lost: %+v", got)
	}

	in = &FxResp{ID: 11, Kind: KOk, Count: 12}
	got, err = DecodeFxResp(in.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if got.Count != 12 || got.Lock != nil {
		t.Fatalf("KOk lost: %+v", got)
	}
	in.Lock = &LockInfo{Typ: 0, Start: 1, End: 2, Pid: 3}
	got, err = DecodeFxResp(in.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if got.Lock == nil || *got.Lock != *in.Lock {
		t.Fatalf("lock lost: %+v", got.Lock)
	}

	in = &FxResp{ID: 12, Kind: KErr, Err: "interrupted", Errno: 4}
	got, err = DecodeFxResp(in.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if got.Err != "interrupted" || got.Errno != 4 {
		t.Fatalf("error lost: %+v", got)
	}
}

// A request without a terminal mode stays on the older wire version, so a
// daemon that only decodes version 2 keeps serving pipe requests and rejects
// only the TTY requests whose mode it cannot honour.
func TestExecReqEncode__UsesLegacyVersionWithoutTerminalMode(t *testing.T) {
	pipe := &ExecReq{Target: "/bin/cat", Argv: []string{"/bin/cat"}, Dir: "/tmp"}
	encoded := pipe.Encode()
	if len(encoded) == 0 || encoded[0] != legacyExecProtocolVersion {
		t.Fatalf("pipe request wire version = %d, want %d", encoded[0], legacyExecProtocolVersion)
	}
	decoded, err := DecodeExecReq(encoded)
	if err != nil {
		t.Fatalf("pipe request no longer decodes: %v", err)
	}
	if decoded.Termios != nil || decoded.Target != pipe.Target {
		t.Fatalf("pipe request round trip = %+v", decoded)
	}
	tty := &ExecReq{Target: "/bin/sh", Argv: []string{"/bin/sh"}, TTY: true, Termios: []byte{1, 2, 3}}
	if encoded := tty.Encode(); encoded[0] != execProtocolVersion {
		t.Fatalf("TTY request wire version = %d, want %d", encoded[0], execProtocolVersion)
	}
}
