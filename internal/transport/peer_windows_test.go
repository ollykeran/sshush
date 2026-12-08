package transport

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"path/filepath"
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

// The list of processes names a process that may not be opened: the System
// process (pid 4), say, which a test may not open either.
func TestProcessName(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := processName(uint32(os.Getpid())), filepath.Base(exe); !strings.EqualFold(got, want) {
		t.Errorf("processName(self) = %q, want %q", got, want)
	}
	if got := processName(4); got != "System" {
		t.Errorf("processName(4) = %q, want System", got)
	}
	if got := processExe(4); got != "System" {
		t.Errorf("processExe(4) = %q, want the name from the list", got)
	}
}
