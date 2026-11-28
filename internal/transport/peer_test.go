package transport

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestPeerOf_socket(t *testing.T) {
	path := filepath.Join(socketDir(t), "agent.sock")
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- conn
	}()
	client, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, ok := <-accepted
	if !ok {
		t.Fatal("accept failed")
	}
	defer conn.Close()
	if p := PeerOf(conn); p.PID != uint32(os.Getpid()) || p.Exe == "" || p.User == "" {
		t.Errorf("peer = %+v, want this process, %d", p, os.Getpid())
	}
}

func TestPeerOf_unknown(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if p := PeerOf(a); p != (Peer{}) {
		t.Errorf("peer of an in-memory connection = %+v", p)
	}
}
