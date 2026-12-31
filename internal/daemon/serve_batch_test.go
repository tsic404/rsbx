package daemon

import (
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"rsbx/internal/proto"
)

func TestServeFSBatch__NegotiatesCapabilityAndExecutesInOrder(t *testing.T) {
	srv := &Server{Logf: func(string, ...any) {}}
	client, server := net.Pipe()
	defer client.Close()
	go srv.ServeConn(server)

	if err := proto.WriteFrame(client, proto.TSession, proto.SessionPayload("batch-sess")); err != nil {
		t.Fatal(err)
	}
	f, err := proto.ReadFrame(client)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != proto.TInvalidate {
		t.Fatalf("first reply type=%#x, want TInvalidate", f.Type)
	}
	if err := proto.WriteFrame(client, proto.TCap, proto.CapPayload(proto.CapWriteBatch)); err != nil {
		t.Fatal(err)
	}
	f, err = proto.ReadFrame(client)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != proto.TCapAck {
		t.Fatalf("cap reply type=%#x, want TCapAck", f.Type)
	}
	caps, err := proto.DecodeCap(f.Payload)
	if err != nil || caps&proto.CapWriteBatch == 0 {
		t.Fatalf("cap reply caps=%d err=%v", caps, err)
	}

	dir := t.TempDir()
	p := filepath.Join(dir, "out.bin")
	if err := os.WriteFile(p, make([]byte, 16), 0o600); err != nil {
		t.Fatal(err)
	}
	// Open the file through the connection so the daemon owns a descriptor.
	openReq := &proto.FxReq{ID: 1, Op: proto.FxOpen, Path: p, Flags: uint32(os.O_WRONLY)}
	if err := proto.WriteFxReq(client, openReq); err != nil {
		t.Fatal(err)
	}
	f, err = proto.ReadFrame(client)
	if err != nil {
		t.Fatal(err)
	}
	openResp, err := proto.DecodeFxResp(f.Payload)
	if err != nil || openResp.Kind != proto.KHandle || openResp.Handle == 0 {
		t.Fatalf("open reply=%+v err=%v", openResp, err)
	}
	h := openResp.Handle

	batch := &proto.BatchReq{ID: 77, Items: []*proto.FxReq{
		{ID: 2, Op: proto.FxPwrite, Handle: h, Path: p, Offset: 0, Data: []byte("abcd")},
		{ID: 3, Op: proto.FxPwrite, Handle: h, Path: p, Offset: 4, Data: []byte("efgh")},
		{ID: 4, Op: proto.FxStat, Path: p},
		{ID: 5, Op: proto.FxPwrite, Handle: 999999, Path: p, Offset: 0, Data: []byte("zz")},
	}}
	if err := proto.WriteFrame(client, proto.TBatchReq, batch.Encode()); err != nil {
		t.Fatal(err)
	}
	f, err = proto.ReadFrame(client)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != proto.TBatchResp {
		t.Fatalf("batch reply type=%#x, want TBatchResp", f.Type)
	}
	resp, err := proto.DecodeBatchResp(f.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if resp.ID != 77 || len(resp.Items) != 4 {
		t.Fatalf("batch reply id=%d items=%d", resp.ID, len(resp.Items))
	}
	for i, wantID := range []uint32{2, 3, 4, 5} {
		if resp.Items[i].ID != wantID {
			t.Fatalf("reply item %d id=%d want %d", i, resp.Items[i].ID, wantID)
		}
	}
	if resp.Items[0].Kind != proto.KOk || resp.Items[0].Count != 4 || resp.Items[1].Count != 4 {
		t.Fatalf("write results = %+v %+v", resp.Items[0], resp.Items[1])
	}
	if resp.Items[2].Kind != proto.KErr || resp.Items[2].Errno != uint32(syscall.EINVAL) {
		t.Fatalf("non-write batch item = %+v", resp.Items[2])
	}
	if resp.Items[3].Kind != proto.KErr || resp.Items[3].Errno != uint32(syscall.EBADF) {
		t.Fatalf("bad-handle batch item = %+v", resp.Items[3])
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(data[:8]) != "abcdefgh" {
		t.Fatalf("file bytes = %q, want abcdefgh", data[:8])
	}
}

func openBatchSession(t *testing.T) (net.Conn, uint64, string) {
	t.Helper()
	return openBatchSessionOn(t, &Server{Logf: func(string, ...any) {}})
}

func openBatchSessionOn(t *testing.T, srv *Server) (net.Conn, uint64, string) {
	t.Helper()
	if srv.Logf == nil {
		srv.Logf = func(string, ...any) {}
	}
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	go srv.ServeConn(server)
	if err := proto.WriteFrame(client, proto.TSession, proto.SessionPayload("batch-sess")); err != nil {
		t.Fatal(err)
	}
	if _, err := proto.ReadFrame(client); err != nil {
		t.Fatal(err)
	}
	if err := proto.WriteFrame(client, proto.TCap, proto.CapPayload(proto.CapWriteBatch)); err != nil {
		t.Fatal(err)
	}
	if _, err := proto.ReadFrame(client); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "out.bin")
	if err := os.WriteFile(p, make([]byte, 16), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := proto.WriteFxReq(client, &proto.FxReq{ID: 1, Op: proto.FxOpen, Path: p, Flags: uint32(os.O_WRONLY)}); err != nil {
		t.Fatal(err)
	}
	f, err := proto.ReadFrame(client)
	if err != nil {
		t.Fatal(err)
	}
	openResp, err := proto.DecodeFxResp(f.Payload)
	if err != nil || openResp.Kind != proto.KHandle || openResp.Handle == 0 {
		t.Fatalf("open reply=%+v err=%v", openResp, err)
	}
	return client, openResp.Handle, p
}

func readBatchReply(t *testing.T, client net.Conn) *proto.BatchResp {
	t.Helper()
	f, err := proto.ReadFrame(client)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != proto.TBatchResp {
		t.Fatalf("batch reply type=%#x, want TBatchResp", f.Type)
	}
	resp, err := proto.DecodeBatchResp(f.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestServeFSBatch__MovedTargetAtExecutionFailsWithoutWrite(t *testing.T) {
	client, h, p := openBatchSession(t)
	moved := p + ".moved"
	if err := os.Rename(p, moved); err != nil {
		t.Fatal(err)
	}
	batch := &proto.BatchReq{ID: 81, Items: []*proto.FxReq{
		{ID: 2, Op: proto.FxPwrite, Handle: h, Path: p, Offset: 0, Data: []byte("abcd")},
		{ID: 3, Op: proto.FxPwrite, Handle: h, Path: p, Offset: 4, Data: []byte("efgh")},
	}}
	if err := proto.WriteFrame(client, proto.TBatchReq, batch.Encode()); err != nil {
		t.Fatal(err)
	}
	resp := readBatchReply(t, client)
	if resp.ID != 81 || len(resp.Items) != 2 {
		t.Fatalf("batch reply id=%d items=%d", resp.ID, len(resp.Items))
	}
	for i, item := range resp.Items {
		if item.Kind != proto.KErr || item.Errno != uint32(syscall.EACCES) || item.Count != 0 {
			t.Fatalf("moved-target item %d = %+v, want KErr EACCES count 0", i, item)
		}
	}
	data, err := os.ReadFile(moved)
	if err != nil {
		t.Fatal(err)
	}
	if string(data[:8]) != "\x00\x00\x00\x00\x00\x00\x00\x00" {
		t.Fatalf("moved file was written: %q", data[:8])
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("moved path still exists at %s: %v", p, err)
	}
}

func TestServeFSBatch__MissingItemPathFailsWithoutWrite(t *testing.T) {
	client, h, p := openBatchSession(t)
	batch := &proto.BatchReq{ID: 82, Items: []*proto.FxReq{
		{ID: 2, Op: proto.FxPwrite, Handle: h, Offset: 0, Data: []byte("abcd")},
	}}
	if err := proto.WriteFrame(client, proto.TBatchReq, batch.Encode()); err != nil {
		t.Fatal(err)
	}
	resp := readBatchReply(t, client)
	if len(resp.Items) != 1 || resp.Items[0].Kind != proto.KErr || resp.Items[0].Errno != uint32(syscall.EACCES) {
		t.Fatalf("unconfirmed-path item = %+v, want KErr EACCES", resp.Items)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(data[:4]) != "\x00\x00\x00\x00" {
		t.Fatalf("unconfirmed item wrote bytes: %q", data[:4])
	}
}

func TestServeFSBatch__TargetMovedBetweenItemsFailsOnlyLaterItem(t *testing.T) {
	var p, moved string
	srv := &Server{}
	srv.batchBeforeItemHook = func(index int, item *proto.FxReq) {
		if index == 1 {
			if err := os.Rename(p, moved); err != nil {
				t.Errorf("move target between items: %v", err)
			}
		}
	}
	client, h, opened := openBatchSessionOn(t, srv)
	p, moved = opened, opened+".moved"
	batch := &proto.BatchReq{ID: 84, Items: []*proto.FxReq{
		{ID: 2, Op: proto.FxPwrite, Handle: h, Path: p, Offset: 0, Data: []byte("abcd")},
		{ID: 3, Op: proto.FxPwrite, Handle: h, Path: p, Offset: 4, Data: []byte("efgh")},
	}}
	if err := proto.WriteFrame(client, proto.TBatchReq, batch.Encode()); err != nil {
		t.Fatal(err)
	}
	resp := readBatchReply(t, client)
	if len(resp.Items) != 2 {
		t.Fatalf("batch reply items=%d", len(resp.Items))
	}
	if first := resp.Items[0]; first.ID != 2 || first.Kind != proto.KOk || first.Count != 4 {
		t.Fatalf("first item = %+v, want ID 2 KOk count 4", first)
	}
	if second := resp.Items[1]; second.ID != 3 || second.Kind != proto.KErr || second.Errno != uint32(syscall.EACCES) || second.Count != 0 {
		t.Fatalf("later moved item = %+v, want ID 3 KErr EACCES count 0", second)
	}
	data, err := os.ReadFile(moved)
	if err != nil {
		t.Fatal(err)
	}
	if string(data[:8]) != "abcd\x00\x00\x00\x00" {
		t.Fatalf("moved file bytes = %q, want first item only", data[:8])
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("moved path still exists at %s: %v", p, err)
	}
}

func TestServeFSBatch__UnmovedTargetInsideDirectoryExecutes(t *testing.T) {
	client, h, p := openBatchSession(t)
	batch := &proto.BatchReq{ID: 83, Items: []*proto.FxReq{
		{ID: 2, Op: proto.FxPwrite, Handle: h, Path: p, Offset: 0, Data: []byte("abcd")},
		{ID: 3, Op: proto.FxPwrite, Handle: h, Path: p, Offset: 4, Data: []byte("efgh")},
	}}
	if err := proto.WriteFrame(client, proto.TBatchReq, batch.Encode()); err != nil {
		t.Fatal(err)
	}
	resp := readBatchReply(t, client)
	if len(resp.Items) != 2 {
		t.Fatalf("batch reply items=%d", len(resp.Items))
	}
	for i, item := range resp.Items {
		if item.Kind != proto.KOk || item.Count != 4 {
			t.Fatalf("in-target item %d = %+v, want KOk count 4", i, item)
		}
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(data[:8]) != "abcdefgh" {
		t.Fatalf("in-target batch bytes = %q, want abcdefgh", data[:8])
	}
}
