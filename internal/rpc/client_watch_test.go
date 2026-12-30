package rpc

import (
	"io"
	"net"
	"testing"
	"time"

	"rsbx/internal/proto"
)

func TestFSWatch__SendsTargetsAfterSessionAndDeliversEvents(t *testing.T) {
	sessionCh := make(chan string, 1)
	targetsCh := make(chan []string, 1)
	watchCh := make(chan []string, 1)
	failCh := make(chan struct{}, 1)
	fs := covRPCStartRaw(t, func(conn net.Conn) {
		for {
			f, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			switch f.Type {
			case proto.TSession:
				token, err := proto.DecodeSessionPayload(f.Payload)
				if err != nil {
					return
				}
				sessionCh <- token
			case proto.TWatch:
				targets, err := proto.DecodeWatch(f.Payload)
				if err != nil {
					return
				}
				targetsCh <- targets
			case proto.TFxReq:
				req, err := proto.DecodeFxReq(f.Payload)
				if err != nil {
					return
				}
				if err := proto.WriteFrame(conn, proto.TWatchEvent, proto.WatchEventPayload(proto.WatchInvalidate, []string{"/root/skills/a"})); err != nil {
					return
				}
				if err := proto.WriteFrame(conn, proto.TWatchEvent, proto.WatchEventPayload(proto.WatchFailure, nil)); err != nil {
					return
				}
				reply := &proto.FxResp{ID: req.ID, Kind: proto.KOk}
				_ = proto.WriteFrame(conn, proto.TFxResp, reply.Encode())
				_, _ = io.Copy(io.Discard, conn)
				return
			}
		}
	})
	fs.SetSession("sess")
	fs.SetWatchTargets([]string{"/root/skills"})
	fs.OnWatch(func(names []string) { watchCh <- names })
	fs.OnWatchFailure(func() { failCh <- struct{}{} })
	if _, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/"}); err != nil {
		t.Fatalf("Do: %v", err)
	}
	select {
	case token := <-sessionCh:
		if token != "sess" {
			t.Fatalf("session token = %q", token)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no session frame observed")
	}
	select {
	case targets := <-targetsCh:
		if len(targets) != 1 || targets[0] != "/root/skills" {
			t.Fatalf("watch targets = %v", targets)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no watch subscription observed")
	}
	select {
	case names := <-watchCh:
		if len(names) != 1 || names[0] != "/root/skills/a" {
			t.Fatalf("watch invalidation names = %v", names)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no watch invalidation delivered")
	}
	select {
	case <-failCh:
	case <-time.After(2 * time.Second):
		t.Fatal("no watch failure delivered")
	}
}

func TestFSWatch__MalformedEventIsIgnored(t *testing.T) {
	fs := covRPCStartRaw(t, func(conn net.Conn) {
		f, err := proto.ReadFrame(conn)
		if err != nil {
			return
		}
		req, err := proto.DecodeFxReq(f.Payload)
		if err != nil {
			return
		}
		_ = proto.WriteFrame(conn, proto.TWatchEvent, []byte{1, 2})
		reply := &proto.FxResp{ID: req.ID, Kind: proto.KOk}
		_ = proto.WriteFrame(conn, proto.TFxResp, reply.Encode())
		_, _ = io.Copy(io.Discard, conn)
	})
	if _, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/"}); err != nil {
		t.Fatalf("malformed watch event broke the request: %v", err)
	}
}

func TestFSWatch__FailureWithNoListenerAndEmptyInvalidationAreIgnored(t *testing.T) {
	fs := covRPCStartRaw(t, func(conn net.Conn) {
		f, err := proto.ReadFrame(conn)
		if err != nil {
			return
		}
		req, err := proto.DecodeFxReq(f.Payload)
		if err != nil {
			return
		}
		_ = proto.WriteFrame(conn, proto.TWatchEvent, proto.WatchEventPayload(proto.WatchInvalidate, nil))
		_ = proto.WriteFrame(conn, proto.TWatchEvent, proto.WatchEventPayload(proto.WatchFailure, []string{"lost"}))
		reply := &proto.FxResp{ID: req.ID, Kind: proto.KOk}
		_ = proto.WriteFrame(conn, proto.TFxResp, reply.Encode())
		_, _ = io.Copy(io.Discard, conn)
	})
	if _, err := fs.Do(&proto.FxReq{Op: proto.FxStat, Path: "/"}); err != nil {
		t.Fatalf("Do: %v", err)
	}
	var seen int
	fs.OnWatch(func([]string) { seen++ })
	fs.deliverWatch(proto.WatchInvalidate, nil)
	fs.deliverWatch(proto.WatchFailure, []string{"x"})
	if seen != 0 {
		t.Fatalf("empty invalidation called listener %d times", seen)
	}
}
