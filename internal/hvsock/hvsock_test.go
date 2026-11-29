package hvsock

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/secfile"
)

func testInfo(t *testing.T) Info {
	t.Helper()
	i, err := newInfo(`\\.\pipe\x`, 47122)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func shake(client, server Info) (clientErr, serverErr error) {
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() {
		err := ServerHandshake(b, server)
		_ = b.Close()
		done <- err
	}()
	_ = a.SetDeadline(time.Now().Add(5 * time.Second))
	clientErr = ClientHandshake(a, client)
	_ = a.Close()
	return clientErr, <-done
}

func TestHandshake(t *testing.T) {
	i := testInfo(t)
	if c, s := shake(i, i); c != nil || s != nil {
		t.Errorf("with the secret: client %v, server %v", c, s)
	}
	if c, s := shake(testInfo(t), i); c == nil || s == nil {
		t.Errorf("with another secret: client %v, server %v", c, s)
	}
}

// Whatever listens on the port, the client must see that it knows the secret
// before it says anything; and the server must not take back the proof it
// gave itself.
func TestHandshake_aProofCannotBeSentBack(t *testing.T) {
	i := testInfo(t)
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- ServerHandshake(b, i) }()
	_ = a.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = a.Write(append([]byte(magic), make([]byte, nonceSize)...))
	reply := make([]byte, nonceSize+32)
	if _, err := a.Read(reply); err != nil {
		t.Fatal(err)
	}
	_, _ = a.Write(reply[nonceSize:])
	if err := <-done; err == nil {
		t.Error("the server's own proof got a client in")
	}
}

func TestHandshake_somethingElseIsHungUpOn(t *testing.T) {
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- ServerHandshake(b, testInfo(t)) }()
	_, _ = a.Write(make([]byte, len(magic)+nonceSize))
	if err := <-done; err == nil || !strings.Contains(err.Error(), "not an sshush client") {
		t.Errorf("err = %v", err)
	}
}

func TestInfoFile(t *testing.T) {
	path := InfoPath(filepath.Join(t.TempDir(), "sub"))
	i := testInfo(t)
	if err := i.write(path); err != nil {
		t.Fatal(err)
	}
	if private, err := secfile.IsPrivate(path); err != nil || !private {
		t.Errorf("private = %v, %v", private, err)
	}
	if got, err := ReadInfo(path, i.Socket); err != nil || got != i {
		t.Errorf("read %+v, %v", got, err)
	}
	if _, err := ReadInfo(path, `\\.\pipe\another`); err == nil {
		t.Error("an agent on another pipe passed for this one")
	}
	removeIfOurs(path, testInfo(t))
	if _, err := os.Stat(path); err != nil {
		t.Error("another agent's file was removed")
	}
	removeIfOurs(path, i)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("the file is still there")
	}
}

func TestParseInfo_refuses(t *testing.T) {
	for _, bad := range []string{"", "{}", `{"port":1,"secret":"00"}`, `{"port":0,"secret":"` + strings.Repeat("00", nonceSize) + `"}`} {
		if _, err := ParseInfo([]byte(bad)); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}
