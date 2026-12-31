package sandbox

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
)

func BenchmarkBrokerRelayThroughput(b *testing.B) {
	payload := bytes.Repeat([]byte{'x'}, 1<<20)
	ctx, cancel := context.WithCancel(context.Background())
	client, sandbox := net.Pipe()
	upstream, daemon := net.Pipe()
	br := &broker{
		ctx:    ctx,
		cancel: cancel,
		dial:   func(context.Context) (net.Conn, error) { return upstream, nil },
		conns:  make(map[net.Conn]struct{}),
	}
	go br.relay(client)
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		io.Copy(io.Discard, daemon)
	}()
	b.Cleanup(func() {
		cancel()
		sandbox.Close()
		client.Close()
		daemon.Close()
		upstream.Close()
		<-drained
	})

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := sandbox.Write(payload); err != nil {
			b.Fatal(err)
		}
	}
}
