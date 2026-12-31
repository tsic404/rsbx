package proto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

func encodedTestFrame(typ byte, payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	binary.BigEndian.PutUint32(out[:4], uint32(len(payload)))
	out[4] = typ
	copy(out[5:], payload)
	return out
}

func TestFrameReaderReusesPayloadBufferAcrossFrames(t *testing.T) {
	var stream []byte
	stream = append(stream, encodedTestFrame(TStdout, bytes.Repeat([]byte{'a'}, 128))...)
	stream = append(stream, encodedTestFrame(TStderr, bytes.Repeat([]byte{'b'}, 32))...)

	fr := NewFrameReader(bytes.NewReader(stream))
	first, err := fr.ReadFrame()
	if err != nil {
		t.Fatalf("first ReadFrame: %v", err)
	}
	if first.Type != TStdout || len(first.Payload) != 128 || first.Payload[0] != 'a' {
		t.Fatalf("first frame = {%d, len %d, first %q}, want stdout 128 bytes of a", first.Type, len(first.Payload), first.Payload[:1])
	}
	second, err := fr.ReadFrame()
	if err != nil {
		t.Fatalf("second ReadFrame: %v", err)
	}
	if second.Type != TStderr || len(second.Payload) != 32 || second.Payload[0] != 'b' {
		t.Fatalf("second frame = {%d, len %d, first %q}, want stderr 32 bytes of b", second.Type, len(second.Payload), second.Payload[:1])
	}
	if &first.Payload[0] != &second.Payload[0] {
		t.Fatal("ReadFrame allocated a new payload buffer instead of reusing the previous one")
	}
	if _, err := fr.ReadFrame(); !errors.Is(err, io.EOF) {
		t.Fatalf("after last frame error = %v, want EOF", err)
	}
}

func TestFrameReaderReadsFramesLargerThanReadBuffer(t *testing.T) {
	payload := bytes.Repeat([]byte{0x5a}, 200<<10)
	stream := append(encodedTestFrame(TStdout, payload), encodedTestFrame(TStderr, []byte("tail"))...)

	fr := NewFrameReader(bytes.NewReader(stream))
	frame, err := fr.ReadFrame()
	if err != nil {
		t.Fatalf("large ReadFrame: %v", err)
	}
	if frame.Type != TStdout || !bytes.Equal(frame.Payload, payload) {
		t.Fatalf("large frame = type %d len %d, want %d bytes of 0x5a", frame.Type, len(frame.Payload), len(payload))
	}
	next, err := fr.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame after large frame: %v", err)
	}
	if next.Type != TStderr || string(next.Payload) != "tail" {
		t.Fatalf("next frame = {%d, %q}, want tail", next.Type, next.Payload)
	}
}

func TestFrameReaderRejectsOversizedFrame(t *testing.T) {
	var header [5]byte
	binary.BigEndian.PutUint32(header[:4], MaxFrame+1)
	header[4] = TStdout
	if _, err := NewFrameReader(bytes.NewReader(header[:])).ReadFrame(); err == nil || !strings.Contains(err.Error(), "frame too large") {
		t.Fatalf("oversized frame error = %v, want frame too large", err)
	}
}

func TestStreamChunkSizeFitsFrameLimit(t *testing.T) {
	if StreamChunkSize <= 0 || StreamChunkSize > MaxIO || StreamChunkSize > MaxFrame {
		t.Fatalf("StreamChunkSize = %d, want within (0, %d] and <= MaxFrame %d", StreamChunkSize, MaxIO, MaxFrame)
	}
}

func benchmarkFrameStream(b *testing.B, payload []byte, read func(*testing.B, []byte) int) {
	stream := bytes.Repeat(encodedTestFrame(TStdout, payload), 1000)
	b.SetBytes(int64(len(stream)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		read(b, stream)
	}
}

func BenchmarkReadFrameSmallFrames(b *testing.B) {
	benchmarkFrameStream(b, bytes.Repeat([]byte{'x'}, 512), func(b *testing.B, stream []byte) int {
		r := bytes.NewReader(stream)
		total := 0
		for {
			f, err := ReadFrame(r)
			if errors.Is(err, io.EOF) {
				return total
			}
			if err != nil {
				b.Fatal(err)
			}
			total += len(f.Payload)
		}
	})
}

func BenchmarkFrameReaderSmallFrames(b *testing.B) {
	benchmarkFrameStream(b, bytes.Repeat([]byte{'x'}, 512), func(b *testing.B, stream []byte) int {
		fr := NewFrameReader(bytes.NewReader(stream))
		total := 0
		for {
			f, err := fr.ReadFrame()
			if errors.Is(err, io.EOF) {
				return total
			}
			if err != nil {
				b.Fatal(err)
			}
			total += len(f.Payload)
		}
	})
}
