package daemon

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"rsbx/internal/proto"
)

// A read reply is written from the buffer that filled it and released for
// reuse only once the write has finished, so two replies can share a pooled
// buffer over the life of a connection but never at the same time. These tests
// judge that promise from the wire: what a client receives must be the bytes of
// the file it asked for, for every request size and in any interleaving.

func fsPattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i) ^ byte(i>>8) ^ byte(i>>16)
	}
	return b
}

type fsPeer struct {
	t    *testing.T
	conn net.Conn
	id   uint32
}

// fsPeer starts one filesystem connection to a real server and speaks the same
// frames a mounted sandbox does.
func newFSPeer(t *testing.T) *fsPeer {
	t.Helper()
	srv := &Server{Logf: func(string, ...any) {}}
	client, server := net.Pipe()
	go srv.ServeConn(server)
	t.Cleanup(func() { client.Close() })
	return &fsPeer{t: t, conn: client}
}

func (p *fsPeer) ask(req *proto.FxReq) (*proto.FxResp, error) {
	p.id++
	req.ID = p.id
	if err := proto.WriteFxReq(p.conn, req); err != nil {
		return nil, fmt.Errorf("write request %d: %w", req.ID, err)
	}
	f, err := proto.ReadFrame(p.conn)
	if err != nil {
		return nil, fmt.Errorf("read reply %d: %w", req.ID, err)
	}
	if f.Type != proto.TFxResp {
		return nil, fmt.Errorf("reply %d has frame type %#x, want a filesystem reply", req.ID, f.Type)
	}
	resp, err := proto.DecodeFxResp(f.Payload)
	if err != nil {
		return nil, fmt.Errorf("decode reply %d: %w", req.ID, err)
	}
	if resp.ID != req.ID {
		return nil, fmt.Errorf("reply carries id %d, want %d", resp.ID, req.ID)
	}
	if resp.Errno != 0 {
		return nil, fmt.Errorf("request %d (op %d) failed with errno %d", req.ID, req.Op, resp.Errno)
	}
	return resp, nil
}

func (p *fsPeer) must(req *proto.FxReq) *proto.FxResp {
	p.t.Helper()
	resp, err := p.ask(req)
	if err != nil {
		p.t.Fatal(err)
	}
	return resp
}

func (p *fsPeer) open(path string) uint64 {
	p.t.Helper()
	resp := p.must(&proto.FxReq{Op: proto.FxOpen, Path: path, Flags: uint32(os.O_RDONLY)})
	if resp.Kind != proto.KHandle {
		p.t.Fatalf("open of %s answered kind %d, want a handle", path, resp.Kind)
	}
	return resp.Handle
}

func (p *fsPeer) pread(h uint64, off int64, size int) []byte {
	p.t.Helper()
	resp := p.must(&proto.FxReq{Op: proto.FxPread, Handle: h, Offset: off, Size: uint32(size)})
	if resp.Kind != proto.KData {
		p.t.Fatalf("pread answered kind %d, want data", resp.Kind)
	}
	return resp.Data
}

func writeFSFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// Requests of different sizes reuse the same pooled buffers, so each reply has
// to carry the bytes of its own request, and a read at the end of the file has
// to stay empty.
func TestPreadsOfDifferentSizesInTurn__ReturnEachRequestsBytes(t *testing.T) {
	dir := t.TempDir()
	big := fsPattern(int(proto.MaxIO))
	small := fsPattern(4096)
	bigPath := writeFSFile(t, dir, "big.bin", big)
	smallPath := writeFSFile(t, dir, "small.bin", small)

	p := newFSPeer(t)
	bigHandle := p.open(bigPath)
	smallHandle := p.open(smallPath)

	if got := p.pread(bigHandle, 0, len(big)); !bytes.Equal(got, big) {
		t.Fatalf("first read returned %d bytes that differ from the file", len(got))
	}
	if got := p.pread(smallHandle, 0, len(small)); !bytes.Equal(got, small) {
		t.Fatalf("read of the smaller file returned %d bytes that differ from the file", len(got))
	}
	if got := p.pread(bigHandle, 0, len(big)); !bytes.Equal(got, big) {
		t.Fatalf("read after a smaller reply returned %d bytes that differ from the file", len(got))
	}
	if got := p.pread(bigHandle, int64(len(big)), 4096); len(got) != 0 {
		t.Fatalf("read at the end of the file returned %d bytes, want none", len(got))
	}
	tail := big[len(big)-300000:]
	if got := p.pread(bigHandle, int64(len(big)-300000), 300000); !bytes.Equal(got, tail) {
		t.Fatalf("partial read returned %d bytes that differ from the file tail", len(got))
	}
}

// Two connections read at once through the same server, so buffers released by
// one reply are reused by the other. Every reply must still carry its own
// file's bytes.
func TestConcurrentPreadsOnSeparateConnections__ReturnEachFilesBytes(t *testing.T) {
	dir := t.TempDir()
	files := [2][]byte{fsPattern(int(proto.MaxIO)), bytes.Repeat([]byte{0xA7}, int(proto.MaxIO))}
	for i := range files {
		files[i][0] = byte('0' + i)
	}

	paths := [2]string{
		writeFSFile(t, dir, "first.bin", files[0]),
		writeFSFile(t, dir, "second.bin", files[1]),
	}

	var wg sync.WaitGroup
	errs := make(chan error, len(paths))
	for i := range paths {
		peer := newFSPeer(t)
		handle := peer.open(paths[i])
		wg.Add(1)
		go func(want []byte, handle uint64) {
			defer wg.Done()
			for n := range 50 {
				resp, err := peer.ask(&proto.FxReq{Op: proto.FxPread, Handle: handle, Size: uint32(len(want))})
				if err != nil {
					errs <- err
					return
				}
				if !bytes.Equal(resp.Data, want) {
					errs <- fmt.Errorf("reply %d of this connection carries another file's bytes", n)
					return
				}
			}
		}(files[i], handle)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}
