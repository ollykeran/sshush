package cygsock

import (
	"net"
	"os"
	"testing"
)

func TestPeerPID(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if pid := PeerPID(conn); pid != uint32(os.Getpid()) {
		t.Errorf("PeerPID = %d, want this process, %d", pid, os.Getpid())
	}
}
