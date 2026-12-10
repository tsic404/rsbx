package main

import (
	"io"
	"net"
	"os"
	"testing"
	"time"
)

// stdioConn is what the ssh transport sees: the daemon speaks the frame
// protocol on its own stdin/stdout. Both directions and the no-op deadline
// methods have to behave like a net.Conn.
var _ net.Conn = stdioConn{}

func TestStdioConn__CarriesFramesOverProcessStdinAndStdout(t *testing.T) {
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		t.Fatal(err)
	}
	oldStdin, oldStdout := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = inR, outW
	t.Cleanup(func() {
		os.Stdin, os.Stdout = oldStdin, oldStdout
		inR.Close()
		inW.Close()
		outR.Close()
		outW.Close()
	})

	conn := stdioConn{}

	if _, err := inW.WriteString("ping"); err != nil {
		t.Fatal(err)
	}
	if err := inW.Close(); err != nil {
		t.Fatal(err)
	}
	read := make([]byte, 4)
	if n, err := conn.Read(read); err != nil || n != len(read) {
		t.Fatalf("Read = %d, %v; want %d, nil", n, err, len(read))
	}
	if got := string(read); got != "ping" {
		t.Fatalf("Read carried %q, want %q", got, "ping")
	}

	if n, err := conn.Write([]byte("pong")); err != nil || n != 4 {
		t.Fatalf("Write = %d, %v; want 4, nil", n, err)
	}
	written := make([]byte, 4)
	if _, err := io.ReadFull(outR, written); err != nil {
		t.Fatal(err)
	}
	if got := string(written); got != "pong" {
		t.Fatalf("Write carried %q, want %q", got, "pong")
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("Close = %v, want nil", err)
	}
	if addr := conn.LocalAddr(); addr != nil {
		t.Fatalf("LocalAddr = %v, want nil", addr)
	}
	if addr := conn.RemoteAddr(); addr != nil {
		t.Fatalf("RemoteAddr = %v, want nil", addr)
	}
	for name, set := range map[string]error{
		"SetDeadline":      conn.SetDeadline(time.Now()),
		"SetReadDeadline":  conn.SetReadDeadline(time.Now()),
		"SetWriteDeadline": conn.SetWriteDeadline(time.Now()),
	} {
		if set != nil {
			t.Fatalf("%s = %v, want nil", name, set)
		}
	}
}
