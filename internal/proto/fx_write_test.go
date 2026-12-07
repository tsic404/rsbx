package proto

import (
	"bytes"
	"testing"
)

// The request writer hands a large body to the connection as its own part
// rather than joining it into a frame, so the frame on the wire must still be
// exactly the one the encoder describes.
func TestWriteFxReqWithLargeBody__WritesTheSameFrameAsEncode(t *testing.T) {
	body := make([]byte, MaxIO)
	for i := range body {
		body[i] = byte(i)
	}
	req := &FxReq{ID: 11, Op: FxPwrite, Path: "/tmp/target", Handle: 4, Offset: 1 << 20, Size: uint32(len(body)), Data: body}

	var got bytes.Buffer
	if err := WriteFxReq(&got, req); err != nil {
		t.Fatalf("write request: %v", err)
	}
	var want bytes.Buffer
	if err := WriteFrame(&want, TFxReq, req.Encode()); err != nil {
		t.Fatalf("write reference frame: %v", err)
	}
	if !bytes.Equal(got.Bytes(), want.Bytes()) {
		t.Fatalf("the parts-written frame differs from the encoded one (%d vs %d bytes)", got.Len(), want.Len())
	}

	f, err := ReadFrame(&got)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	back, err := DecodeFxReq(f.Payload)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !bytes.Equal(back.Data, body) || back.Offset != req.Offset || back.Handle != req.Handle || back.Path != req.Path {
		t.Fatalf("request did not survive the parts write")
	}
}

// A read reply carries its payload between the prefix and the tail, and the
// receiving side must see the reply the encoder describes.
func TestWriteFxRespWithData__WritesTheSameFrameAsEncode(t *testing.T) {
	resp := &FxResp{
		ID: 3, Kind: KData, Data: []byte("payload-between-prefix-and-tail"),
		Count: 30, Handle: 9, Epoch: 5, Created: true,
		DirPath: "/dir", DirDev: 1, DirIno: 2,
	}

	var got bytes.Buffer
	if err := WriteFxResp(&got, resp); err != nil {
		t.Fatalf("write reply: %v", err)
	}
	var want bytes.Buffer
	if err := WriteFrame(&want, TFxResp, resp.Encode()); err != nil {
		t.Fatalf("write reference frame: %v", err)
	}
	if !bytes.Equal(got.Bytes(), want.Bytes()) {
		t.Fatalf("the parts-written reply differs from the encoded one (%d vs %d bytes)", got.Len(), want.Len())
	}

	f, err := ReadFrame(&got)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	back, err := DecodeFxResp(f.Payload)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !bytes.Equal(back.Data, resp.Data) || back.Count != resp.Count || back.Epoch != resp.Epoch || back.DirPath != resp.DirPath {
		t.Fatalf("reply did not survive the parts write")
	}
}

// An empty payload is how a read at the end of a file is reported, so it has to
// produce a well-formed frame rather than a bodyless one.
func TestWriteFxRespWithEmptyData__RoundTripsToAnEmptyRead(t *testing.T) {
	resp := &FxResp{ID: 4, Kind: KData, Handle: 12}

	var buf bytes.Buffer
	if err := WriteFxResp(&buf, resp); err != nil {
		t.Fatalf("write reply: %v", err)
	}
	f, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	back, err := DecodeFxResp(f.Payload)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if back.Kind != KData || len(back.Data) != 0 || back.Handle != resp.Handle {
		t.Fatalf("empty read reply came back as kind %d with %d bytes", back.Kind, len(back.Data))
	}
}
