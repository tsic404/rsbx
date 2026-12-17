package proto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestReadFrameTruncatedStream__ReturnsUnexpectedEOF(t *testing.T) {
	if _, err := ReadFrame(bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
		t.Fatalf("empty stream error = %v, want EOF", err)
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{0, 0})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated header error = %v, want unexpected EOF", err)
	}
	frame := []byte{0, 0, 0, 5, TStdout, 'a'}
	if _, err := ReadFrame(bytes.NewReader(frame)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated payload error = %v, want unexpected EOF", err)
	}
}

func TestReadFrameOversizedLength__RejectedBeforeAllocating(t *testing.T) {
	var header [5]byte
	binary.BigEndian.PutUint32(header[:4], MaxFrame+1)
	header[4] = TStdout
	if _, err := ReadFrame(bytes.NewReader(header[:])); err == nil || !strings.Contains(err.Error(), "frame too large") {
		t.Fatalf("oversized frame error = %v", err)
	}
}

// The signed accessors are the same wire encoding as the unsigned ones: a
// signal number and an exit status travel as two's-complement i32.
func TestSignedIntegerAccessors__RoundTripNegativeValues(t *testing.T) {
	var e Enc
	e.I32(-9)
	e.U32(7)
	d := &Dec{B: e.B}
	if got := d.I32(); got != -9 {
		t.Errorf("I32 = %d, want -9", got)
	}
	if got := d.U32(); got != 7 || d.Err != nil {
		t.Errorf("U32 = %d, err %v", got, d.Err)
	}
}

// A decoder that ran out of bytes answers zeroes for everything that follows;
// a caller that checks only the final Err must not see a partial value.
func TestDecoderOnShortInput__AnswersZeroesWithStickyError(t *testing.T) {
	d := &Dec{B: []byte{0x01}}
	if got := d.U16(); got != 0 {
		t.Errorf("U16 = %d", got)
	}
	if !errors.Is(d.Err, io.ErrUnexpectedEOF) {
		t.Fatalf("err = %v, want unexpected EOF", d.Err)
	}
	if d.U8() != 0 || d.U32() != 0 || d.U64() != 0 || d.Str() != "" || d.Raw(1) != nil {
		t.Error("a failed decoder produced a value")
	}
	negative := &Dec{B: nil}
	if negative.Raw(-1) != nil || !errors.Is(negative.Err, io.ErrUnexpectedEOF) {
		t.Fatalf("negative length = %v, %v", negative.Raw(-1), negative.Err)
	}
	short := &Dec{B: []byte{0, 0, 0, 9, 'x'}}
	if got := short.Str(); got != "" || !errors.Is(short.Err, io.ErrUnexpectedEOF) {
		t.Fatalf("overlong string = %q, %v", got, short.Err)
	}
}

func TestDecodeExecReqUnsupportedVersion__Rejected(t *testing.T) {
	if _, err := DecodeExecReq(nil); err == nil {
		t.Fatal("empty payload accepted")
	}
	if _, err := DecodeExecReq([]byte{4}); err == nil || !strings.Contains(err.Error(), "unsupported exec protocol version") {
		t.Fatalf("version 4 error = %v", err)
	}
	// Version 2 predates the terminal mode field; a newer daemon still serves
	// that client, with no mode to apply and the pty default left in place.
	var legacy Enc
	legacy.U8(2)
	legacy.U8(0)
	legacy.U16(0)
	legacy.U16(0)
	legacy.Str("")
	legacy.Str("/bin/x")
	legacy.U32(1)
	legacy.Str("/bin/x")
	legacy.U32(0)
	legacy.Str("")
	req, err := DecodeExecReq(legacy.B)
	if err != nil {
		t.Fatalf("version 2 request rejected: %v", err)
	}
	if req.Termios != nil {
		t.Fatalf("version 2 request carried a terminal mode: %x", req.Termios)
	}
}

// The target is not inferred from argv, but a request without either cannot
// name a program to run; trailing bytes mean the sender and receiver disagree
// about the layout.
func TestDecodeExecReqIncompleteOrTrailing__Rejected(t *testing.T) {
	build := func(target string, argv []string) []byte {
		var e Enc
		e.U8(2)
		e.U8(0)
		e.U16(0)
		e.U16(0)
		e.Str("")
		e.Str(target)
		e.U32(uint32(len(argv)))
		for _, a := range argv {
			e.Str(a)
		}
		e.U32(0)
		e.Str("")
		return e.B
	}
	if _, err := DecodeExecReq(build("", []string{"x"})); err == nil || !strings.Contains(err.Error(), "executable target and argv") {
		t.Fatalf("empty target error = %v", err)
	}
	if _, err := DecodeExecReq(build("/bin/x", nil)); err == nil || !strings.Contains(err.Error(), "executable target and argv") {
		t.Fatalf("empty argv error = %v", err)
	}
	valid := (&ExecReq{Target: "/bin/x", Argv: []string{"/bin/x"}}).Encode()
	if _, err := DecodeExecReq(append(valid, 0)); err == nil || !strings.Contains(err.Error(), "trailing payload bytes") {
		t.Fatalf("trailing byte error = %v", err)
	}
	if _, err := DecodeExecReq(valid[:len(valid)-2]); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated request error = %v", err)
	}
}

func TestDecodeFxReqTruncated__ReturnsUnexpectedEOF(t *testing.T) {
	if _, err := DecodeFxReq([]byte{0, 0, 0, 1, byte(FxStat)}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated request error = %v", err)
	}
}

// A non-data reply is written through the ordinary frame path, so the bytes
// have to be exactly the encoder's output.
func TestWriteFxRespNonData__WritesEncodedFrame(t *testing.T) {
	resp := &FxResp{ID: 21, Kind: KErr, Err: "denied", Errno: 13}
	var buf bytes.Buffer
	if err := WriteFxResp(&buf, resp); err != nil {
		t.Fatal(err)
	}
	frame, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if frame.Type != TFxResp {
		t.Fatalf("frame type = %#x", frame.Type)
	}
	back, err := DecodeFxResp(frame.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if back.Err != "denied" || back.Errno != 13 {
		t.Fatalf("reply = %+v", back)
	}
}

func TestWriteFxReqSmallBody__WritesEncodedFrame(t *testing.T) {
	req := &FxReq{ID: 3, Op: FxStat, Path: "/x", Mode: 0o644}
	var got, want bytes.Buffer
	if err := WriteFxReq(&got, req); err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(&want, TFxReq, req.Encode()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), want.Bytes()) {
		t.Fatal("small request frame differs from the encoder")
	}
}

type covFailingWriter struct{}

func (covFailingWriter) Write([]byte) (int, error) { return 0, errors.New("connection reset") }

type covShortWriter struct{}

func (covShortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

// A gathered write that fails or reports a short count must be surfaced: the
// peer would otherwise wait forever for a body that was never sent.
func TestWriteFrameGatheredWrite__PropagatesFailureAndShortCount(t *testing.T) {
	payload := []byte(strings.Repeat("x", 600)) // beyond the small-FS frame path
	if err := WriteFrame(covFailingWriter{}, TStdout, payload); err == nil || !strings.Contains(err.Error(), "connection reset") {
		t.Fatalf("write error = %v", err)
	}
	if err := WriteFrame(covShortWriter{}, TStdout, payload); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write error = %v", err)
	}
}

// A directory listing marks children this session created; the flag has to be
// carried so a later resolution is not answered from a stale entry. A volatile
// reply has to be recognisable as non-retainable.
func TestFxRespListingCreatedAndVolatile__RoundTripsFlags(t *testing.T) {
	in := &FxResp{
		ID:       5,
		Kind:     KDir,
		Ents:     []DirEntry{{Name: "made", Mode: SIFREG, Attr: Attr{Ino: 9}, Created: true}},
		Created:  true,
		Volatile: true,
		Epoch:    77,
		DirPath:  "/dir",
	}
	out, err := DecodeFxResp(in.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Ents) != 1 || !out.Ents[0].Created || !out.Created || !out.Volatile || out.Epoch != 77 {
		t.Fatalf("reply flags lost: %+v", out)
	}
}

func TestFxRespTruncated__ReturnsUnexpectedEOF(t *testing.T) {
	for _, payload := range [][]byte{
		nil,
		{0, 0, 0, 1},              // id only, no kind
		{0, 0, 0, 1, byte(KStat)}, // stat kind without an attribute body
	} {
		if _, err := DecodeFxResp(payload); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("DecodeFxResp(%v) error = %v, want unexpected EOF", payload, err)
		}
	}
}

func TestExitPayload__RoundTripsThroughParseExit(t *testing.T) {
	for _, status := range []int{0, 1, 127, 255, -1, -9} {
		got := ParseExit(ExitPayload(status))
		if got != status {
			t.Errorf("ParseExit(ExitPayload(%d)) = %d", status, got)
		}
	}
	for _, short := range [][]byte{nil, {0}, {0, 0, 0}} {
		if got := ParseExit(short); got != -1 {
			t.Errorf("ParseExit(%v) = %d, want -1", short, got)
		}
	}
}

func TestSessionPayload__RoundTripsAndRejectsMalformedTokens(t *testing.T) {
	token := "session-token-abc"
	got, err := DecodeSessionPayload(SessionPayload(token))
	if err != nil || got != token {
		t.Fatalf("round trip = %q, %v", got, err)
	}
	if _, err := DecodeSessionPayload(SessionPayload("abc")[:3]); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short payload error = %v", err)
	}
	var long Enc
	long.Str(strings.Repeat("x", 129))
	if _, err := DecodeSessionPayload(long.B); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("long token error = %v", err)
	}
	payload := SessionPayload(token)
	if _, err := DecodeSessionPayload(append(payload, 0)); err == nil || !strings.Contains(err.Error(), "trailing payload bytes") {
		t.Fatalf("trailing byte error = %v", err)
	}
}

// The epoch-only form is what a peer that predates the name list sends; it
// must be accepted verbatim, while a truncated name list is an error.
func TestDecodeInvalidate__ReadsEpochForms(t *testing.T) {
	names := []string{"/a", "/b"}
	epoch, got, err := DecodeInvalidate(InvalidatePayload(42, names))
	if err != nil || epoch != 42 || len(got) != 2 || got[1] != "/b" {
		t.Fatalf("named payload = %d, %v, %v", epoch, got, err)
	}
	raw := make([]byte, 8)
	binary.BigEndian.PutUint64(raw, 1<<40)
	epoch, got, err = DecodeInvalidate(raw)
	if err != nil || epoch != 1<<40 || got != nil {
		t.Fatalf("epoch-only payload = %d, %v, %v", epoch, got, err)
	}
	if _, _, err := DecodeInvalidate([]byte{1, 2}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated payload error = %v", err)
	}
	var truncated Enc
	truncated.U64(5)
	truncated.U32(2)
	truncated.Str("/a")
	if _, _, err := DecodeInvalidate(truncated.B); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated name list error = %v", err)
	}
}
