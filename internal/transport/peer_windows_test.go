package transport

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
)

const peerChildEnv = "SSHUSH_TEST_PEER_PIPE"

// TestPeerChildProcess is not a test of its own: it is the client of
// TestPeerPID_childProcess, in a process of its own.
func TestPeerChildProcess(t *testing.T) {
	pipe := os.Getenv(peerChildEnv)
	if pipe == "" {
		t.Skip("only runs as the child of TestPeerPID_childProcess")
	}
	conn, err := Dial(pipe)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("hello\n"))
	_, _ = io.ReadAll(conn) // until the parent has looked
}

func TestPeerPID_childProcess(t *testing.T) {
	name := testPipe(t)
	l, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run", "^TestPeerChildProcess$")
	cmd.Env = append(os.Environ(), peerChildEnv+"="+name)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	peer := PeerOf(conn)
	_ = conn.Close()
	_ = cmd.Wait()
	if peer.PID != uint32(cmd.Process.Pid) {
		t.Errorf("peer pid = %d, want %d", peer.PID, cmd.Process.Pid)
	}
	if !strings.EqualFold(peer.Exe, exe) || peer.User == "" {
		t.Errorf("peer = %+v, want %s", peer, exe)
	}
}
