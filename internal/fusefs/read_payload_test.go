package fusefs

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"

	"rsbx/internal/proto"
)

// readPattern builds a payload whose bytes differ from their neighbours at
// every offset, so a read that lands at the wrong offset or returns stale bytes
// fails on a mismatch rather than matching by accident.
func readPattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i) ^ byte(i>>8) ^ byte(i>>16)
	}
	return b
}

// A read answered by one reply hands the reply's own bytes to the caller
// instead of copying them into the kernel buffer, so every byte has to arrive
// at its offset.
func TestReadOfOneReply__ReturnsEveryByteAtItsOffset(t *testing.T) {
	mnt, root, _ := cacheMount(t)
	want := readPattern(int(proto.MaxIO))
	p := hostFile(t, root, "one-reply.bin", want, 0o644)

	f, err := os.Open(inView(mnt, p))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()

	got := make([]byte, len(want))
	if n, err := io.ReadFull(f, got); err != nil {
		t.Fatalf("read %d of %d bytes: %v", n, len(want), err)
	}
	if !bytes.Equal(got, want) {
		at := len(want)
		for i := range want {
			if got[i] != want[i] {
				at = i
				break
			}
		}
		t.Fatalf("first difference at offset %d: read %#x, want %#x", at, got[at], want[at])
	}
}

// A read that starts inside the last reply-sized window gets the file's tail,
// and only the tail: the bytes after it are not the file's.
func TestReadStartingBeforeEndOfFile__ReturnsTailThenEOF(t *testing.T) {
	mnt, root, _ := cacheMount(t)
	want := readPattern(9000)
	p := hostFile(t, root, "tail.bin", want, 0o644)

	f, err := os.Open(inView(mnt, p))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()

	const off = 8192
	buf := make([]byte, 4096)
	n, err := f.ReadAt(buf, off)
	if n != len(want)-off {
		t.Fatalf("read past %d returned %d bytes, want the file's remaining %d", off, n, len(want)-off)
	}
	if !errors.Is(err, io.EOF) {
		t.Fatalf("a read that stopped at the last byte reported err=%v, want EOF", err)
	}
	if !bytes.Equal(buf[:n], want[off:]) {
		t.Fatalf("tail read returned %q, want %q", buf[:n], want[off:])
	}

	if n, err := f.ReadAt(buf, int64(len(want))); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("read at the end returned %d bytes and err=%v, want 0 bytes and EOF", n, err)
	}
}

// A reply carries exactly what the daemon read, so a file shorter than the
// request must not expose bytes beyond its end.
func TestReadLongerThanSmallFile__ReturnsOnlyFileBytes(t *testing.T) {
	mnt, root, _ := cacheMount(t)
	want := []byte("tiny")
	p := hostFile(t, root, "tiny.bin", want, 0o644)

	f, err := os.Open(inView(mnt, p))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()

	buf := make([]byte, 8192)
	n, err := f.ReadAt(buf, 0)
	if n != len(want) {
		t.Fatalf("read of a %d-byte file returned %d bytes", len(want), n)
	}
	if !errors.Is(err, io.EOF) {
		t.Fatalf("short read reported err=%v, want EOF", err)
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("read returned %q, want %q", buf[:n], want)
	}
}
