package pageant

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/server"
	"github.com/ollykeran/sshush/internal/transport"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// The encrypted block differs between logon sessions, so what is pinned is
// what becomes of one. That the block itself is right is for
// TestServePipe_plink, against PuTTY.
func TestPipeNameFor(t *testing.T) {
	block := append([]byte("Pageant"), make([]byte, 9)...)
	// sha256 of 00 00 00 10, then the block.
	want := `\\.\pipe\pageant.alice.2e9e7389b30cd8240bf15518e9a228d6537dc38d64b2070a189ca2fe5452d492`
	if got := pipeNameFor("alice", block); got != want {
		t.Errorf("name = %s, want %s", got, want)
	}
}

func TestPipeName_isStable(t *testing.T) {
	a, err := PipeName()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := PipeName()
	if a != b || !strings.HasPrefix(a, `\\.\pipe\pageant.`) || len(a[strings.LastIndex(a, ".")+1:]) != 64 {
		t.Errorf("names %s and %s", a, b)
	}
}

func serveAgentConn(keyring sshagent.Agent) func(net.Conn) {
	return func(conn net.Conn) {
		defer conn.Close()
		_ = sshagent.ServeAgent(keyring, conn)
	}
}

// The pipe has no 8 KiB cap, and takes one server.
func TestServePipe(t *testing.T) {
	var b [6]byte
	_, _ = rand.Read(b[:])
	name := `\\.\pipe\sshush-pageant-test-` + hex.EncodeToString(b[:])
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	keyring := keyringWith(t, 200, strings.Repeat("long comment ", 8))
	done := servePipe(ctx, name, serveAgentConn(keyring), io.Discard)
	if done == nil {
		t.Fatal("the pipe was not served")
	}
	conn, err := transport.Dial(name)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if list, err := sshagent.NewClient(conn).List(); err != nil || len(list) != 200 {
		t.Errorf("listed %d, %v", len(list), err)
	}
	var said bytes.Buffer
	if servePipe(ctx, name, serveAgentConn(keyring), &said) != nil || said.Len() == 0 {
		t.Error("a second server took the name")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("it did not stop")
	}
}

type onlyKey struct{ blob []byte }

func (k onlyKey) Authorized(pub ssh.PublicKey) bool { return bytes.Equal(pub.Marshal(), k.blob) }

// PuTTY's plink signs in with a key only the pipe can give it. It takes the
// pipe PuTTY looks for, so it is run only when asked for.
func TestServePipe_plink(t *testing.T) {
	if os.Getenv("SSHUSH_TEST_PLINK") != "1" {
		t.Skip("set SSHUSH_TEST_PLINK=1 to run this against PuTTY's plink")
	}
	plink, err := exec.LookPath("plink")
	if err != nil {
		plink = filepath.Join(os.Getenv("ProgramFiles"), "PuTTY", "plink.exe")
	}
	if _, err := os.Stat(plink); err != nil {
		t.Skipf("no plink: %v", err)
	}
	keyring := keyringWith(t, 1, "plink")
	list, _ := keyring.List()
	ctx, cancel := context.WithCancel(context.Background())
	done := ServePipe(ctx, serveAgentConn(keyring), os.Stderr)
	if done == nil {
		cancel()
		t.Skip("another program has Pageant's pipe")
	}
	defer func() { cancel(); <-done }()
	if !PipeServed() {
		t.Error("PipeServed does not see the pipe")
	}

	hostKey := filepath.Join(t.TempDir(), "host_key")
	if _, err := server.EnsureHostKey(hostKey); err != nil {
		t.Fatal(err)
	}
	fp, err := server.HostKeyFingerprint(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	srv := &server.Server{ListenAddr: "127.0.0.1:0", AuthKeys: onlyKey{list[0].Blob}, HostKeyPath: hostKey, Ready: func() { close(ready) }}
	served := make(chan error, 1)
	go func() { served <- srv.ListenAndServe() }()
	defer func() { _ = srv.Close(); <-served }()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not start")
	}
	host, port, _ := net.SplitHostPort(srv.Addr().String())
	run, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	out, _ := exec.CommandContext(run, plink, "-v", "-batch", "-agent", "-noshare", "-hostkey", fp, "-P", port, "-l", "alice", host, "exit").CombinedOutput()
	if !strings.Contains(string(out), "Access granted") {
		t.Errorf("plink did not sign in:\n%s", out)
	}
}
