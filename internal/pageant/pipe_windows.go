package pageant

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"unsafe"

	"github.com/ollykeran/sshush/internal/transport"
	"golang.org/x/sys/windows"
)

var (
	crypt32                = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtectMemory = crypt32.NewProc("CryptProtectMemory")
)

const pipeDir = `\\.\pipe\`

// PipeName is the name of the pipe PuTTY 0.75 and later look for an agent on,
// as its agent_named_pipe_name makes it: the user's name, and a hash of
// "Pageant" encrypted with a key that only this logon session has.
func PipeName() (string, error) {
	user, err := userName()
	if err != nil {
		return "", err
	}
	const blockSize, crossProcess = 16, 1
	block := make([]byte, blockSize) // "Pageant" and NULs
	copy(block, "Pageant")
	// PuTTY goes on with the plain text when this fails, so the name matches
	// either way.
	procCryptProtectMemory.Call(uintptr(unsafe.Pointer(&block[0])), blockSize, crossProcess)
	return pipeNameFor(user, block), nil
}

// pipeNameFor hashes protected as PuTTY does: as an SSH string, its length
// first.
func pipeNameFor(user string, protected []byte) string {
	h := sha256.New()
	_ = binary.Write(h, binary.BigEndian, uint32(len(protected)))
	h.Write(protected)
	return pipeDir + "pageant." + user + "." + hex.EncodeToString(h.Sum(nil))
}

// userName is the user's name as PuTTY's get_username has it: the user
// principal name up to its @, where there is one, else the logon name.
func userName() (string, error) {
	size := uint32(256)
	buf := make([]uint16, size)
	const nameUserPrincipal = 8
	if windows.GetUserNameEx(nameUserPrincipal, &buf[0], &size) == nil {
		name, _, _ := strings.Cut(windows.UTF16ToString(buf), "@")
		if name != "" {
			return name, nil
		}
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("pageant: current user: %w", err)
	}
	name, _, _, err := tu.User.Sid.LookupAccount("")
	if err != nil {
		return "", fmt.Errorf("pageant: current user: %w", err)
	}
	return name, nil
}

// ServePipe answers on Pageant's pipe until ctx is done, handing each
// connection to handle, which owns it. Only the user can open the pipe. It
// says on w when it cannot, and the window then serves everyone. The channel
// returned is closed once it has stopped; it is nil if it did not start.
func ServePipe(ctx context.Context, handle func(net.Conn), w io.Writer) <-chan struct{} {
	name, err := PipeName()
	if err != nil {
		fmt.Fprintf(w, "sshushd: %v; PuTTY will use the Pageant window\n", err)
		return nil
	}
	return servePipe(ctx, name, handle, w)
}

func servePipe(ctx context.Context, name string, handle func(net.Conn), w io.Writer) <-chan struct{} {
	ln, err := transport.Listen(name)
	if err != nil {
		fmt.Fprintf(w, "sshushd: Pageant's pipe: %v; PuTTY will use the Pageant window\n", err)
		return nil
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	go func() {
		defer close(done)
		defer stop()
		for {
			conn, err := ln.Accept()
			if err != nil {
				if ctx.Err() == nil {
					fmt.Fprintf(w, "sshushd: Pageant's pipe: %v\n", err)
				}
				_ = ln.Close()
				return
			}
			go handle(conn)
		}
	}()
	return done
}

// PipeServed reports whether there is a pipe by Pageant's name. It looks
// without connecting.
func PipeServed() bool {
	name, err := PipeName()
	if err != nil {
		return false
	}
	entries, err := os.ReadDir(pipeDir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if strings.EqualFold(e.Name(), strings.TrimPrefix(name, pipeDir)) {
			return true
		}
	}
	return false
}
