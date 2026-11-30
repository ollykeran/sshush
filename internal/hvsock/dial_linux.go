package hvsock

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// connectTimeout is short, as the other end is on the same machine: a port
// nobody listens on is not refused, it just does not answer.
const connectTimeout = 500 * time.Millisecond

// Available reports whether there is a vsock to the host here, as there is
// under WSL2 and not under WSL1.
func Available() bool {
	_, err := os.Stat("/dev/vsock")
	return err == nil
}

// Dial connects to the agent on Windows and passes its challenge.
func Dial(i Info) (io.ReadWriteCloser, error) { return dial(unix.VMADDR_CID_HOST, i) }

func dial(cid uint32, i Info) (io.ReadWriteCloser, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("hvsock: socket: %w", err)
	}
	tv := unix.NsecToTimeval(connectTimeout.Nanoseconds())
	_ = unix.SetsockoptTimeval(fd, unix.AF_VSOCK, unix.SO_VM_SOCKETS_CONNECT_TIMEOUT, &tv)
	// A signal interrupts a connect that waits, which then starts over.
	for {
		if err = unix.Connect(fd, &unix.SockaddrVM{CID: cid, Port: i.Port}); !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err == nil {
		err = unix.SetNonblock(fd, true) // for deadlines, and Close to end a Read
	}
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("hvsock: connect: %w", err)
	}
	f := os.NewFile(uintptr(fd), "vsock")
	_ = f.SetDeadline(time.Now().Add(2 * time.Second))
	if err := ClientHandshake(f, i); err != nil {
		_ = f.Close()
		return nil, err
	}
	_ = f.SetDeadline(time.Time{})
	return f, nil
}
