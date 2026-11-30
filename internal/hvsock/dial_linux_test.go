package hvsock

import (
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// listenLoopback serves one handshake on a vsock loopback port.
func listenLoopback(t *testing.T, i Info) uint32 {
	t.Helper()
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no vsock here: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_LOCAL, Port: unix.VMADDR_PORT_ANY}); err != nil {
		t.Skipf("no vsock loopback here: %v", err)
	}
	if err := unix.Listen(fd, 1); err != nil {
		t.Fatal(err)
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		nfd, _, err := unix.Accept(fd)
		if err != nil {
			return
		}
		f := os.NewFile(uintptr(nfd), "server")
		defer f.Close()
		if ServerHandshake(f, i) == nil {
			_, _ = f.Write([]byte("hello"))
			time.Sleep(100 * time.Millisecond)
		}
	}()
	return sa.(*unix.SockaddrVM).Port
}

func TestDial_loopback(t *testing.T) {
	i := testInfo(t)
	i.Port = listenLoopback(t, i)
	c, err := dial(unix.VMADDR_CID_LOCAL, i)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b := make([]byte, 5)
	if _, err := c.Read(b); err != nil || string(b) != "hello" {
		t.Errorf("read %q, %v", b, err)
	}
}

func TestDial_wrongSecret(t *testing.T) {
	i := testInfo(t)
	wrong := testInfo(t)
	wrong.Port = listenLoopback(t, i)
	if c, err := dial(unix.VMADDR_CID_LOCAL, wrong); err == nil {
		_ = c.Close()
		t.Error("connected with the wrong secret")
	}
}

// Closing must end a read that waits, which needs the poller.
func TestDial_closeEndsARead(t *testing.T) {
	i := testInfo(t)
	i.Port = listenLoopback(t, i)
	c, err := dial(unix.VMADDR_CID_LOCAL, i)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Read(make([]byte, 5))
	done := make(chan struct{})
	go func() { _, _ = c.Read(make([]byte, 1)); close(done) }()
	_ = c.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the read did not end")
	}
}
