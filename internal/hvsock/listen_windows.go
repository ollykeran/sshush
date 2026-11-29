package hvsock

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"
	"unsafe"

	winio "github.com/Microsoft/go-winio"
	"github.com/Microsoft/go-winio/pkg/guid"
	"golang.org/x/sys/windows"
)

const (
	// machineInterval is how often to look for WSL having started: its
	// virtual machine has a new ID each time.
	machineInterval = 5 * time.Second
	// handshakeTimeout bounds the challenge, and maxHandshakes how many go on
	// at once, as anything in WSL can start one.
	handshakeTimeout = 10 * time.Second
	maxHandshakes    = 32
)

// Serve listens on port for the user's WSL virtual machine, whenever it runs,
// and hands each client that passes the challenge to handle, until ctx is
// done. infoPath is the file it keeps for clients while it listens. ready is
// called once it listens, if WSL runs.
func Serve(ctx context.Context, port uint32, infoPath, socket string, handle func(net.Conn), ready func()) error {
	info, err := newInfo(socket, port)
	if err != nil {
		return err
	}
	s := &server{info: info, handle: handle, slots: make(chan struct{}, maxHandshakes), listeners: map[guid.GUID]net.Listener{}}
	defer removeIfOurs(infoPath, info)
	defer s.keep(nil)
	tick := time.NewTicker(machineInterval)
	defer tick.Stop()
	written, reported := false, ""
	for {
		n, err := s.keep(machines())
		// The file is there only while something listens, so that a client
		// does not wait on a port nobody answers.
		if n > 0 && !written {
			if werr := info.write(infoPath); werr != nil {
				err = werr
			} else {
				written = true
			}
		} else if n == 0 && written {
			removeIfOurs(infoPath, info)
			written = false
		}
		if err != nil && err.Error() != reported {
			reported = err.Error()
			fmt.Fprintln(os.Stderr, "sshushd: Hyper-V socket: "+reported)
		}
		if ready != nil {
			ready()
			ready = nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

type server struct {
	info   Info
	handle func(net.Conn)
	slots  chan struct{}

	mu        sync.Mutex
	listeners map[guid.GUID]net.Listener
}

// isWildcard reports whether id stands for more than one virtual machine.
func isWildcard(id guid.GUID) bool {
	return id == winio.HvsockGUIDWildcard() || id == winio.HvsockGUIDChildren() ||
		id == winio.HvsockGUIDBroadcast() || id == winio.HvsockGUIDLoopback()
}

// keep listens for exactly the machines ids, and returns how many it does.
func (s *server) keep(ids []guid.GUID) (n int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	want := map[guid.GUID]bool{}
	for _, id := range ids {
		// A wildcard would let in any virtual machine, whoever's it is.
		if isWildcard(id) || want[id] {
			continue
		}
		want[id] = true
		if s.listeners[id] != nil {
			continue
		}
		ln, lerr := winio.ListenHvsock(&winio.HvsockAddr{VMID: id, ServiceID: winio.VsockServiceID(s.info.Port)})
		if lerr != nil {
			err = lerr
			continue
		}
		s.listeners[id] = ln
		go s.accept(id, ln)
	}
	for id, ln := range s.listeners {
		if !want[id] {
			_ = ln.Close()
			delete(s.listeners, id)
		}
	}
	return len(s.listeners), err
}

func (s *server) accept(id guid.GUID, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			// Dropped, so that the next look at the machines listens again.
			s.mu.Lock()
			if s.listeners[id] == ln {
				delete(s.listeners, id)
			}
			s.mu.Unlock()
			_ = ln.Close()
			return
		}
		select {
		case s.slots <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		go func() {
			_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
			err := ServerHandshake(conn, s.info)
			<-s.slots
			if err != nil {
				_ = conn.Close()
				return
			}
			_ = conn.SetDeadline(time.Time{})
			s.handle(conn)
		}()
	}
}

// machines are the IDs of the virtual machines this user's distros run in.
// Only an administrator may ask Hyper-V, but the wslhost.exe that Windows
// runs for each, as the user, is told the ID on its command line.
func machines() []guid.GUID {
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var ids []guid.GUID
	e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err := windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if !strings.EqualFold(windows.UTF16ToString(e.ExeFile[:]), "wslhost.exe") {
			continue
		}
		if id, ok := machineOf(commandLine(e.ProcessID, me.User.Sid)); ok {
			ids = append(ids, id)
		}
	}
	return ids
}

// commandLine is the command line of the process pid if it runs as user.
func commandLine(pid uint32, user *windows.SID) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var token windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token) != nil {
		return ""
	}
	defer token.Close()
	owner, err := token.GetTokenUser()
	if err != nil || !owner.User.Sid.Equals(user) {
		return ""
	}
	// Words, for the alignment the UNICODE_STRING in it needs.
	buf := make([]uint64, 8<<10)
	var n uint32
	err = windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&buf[0]), uint32(len(buf)*8), &n)
	if err != nil {
		return ""
	}
	return (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0])).String()
}

// machineOf finds --vm-id in wslhost.exe's command line.
func machineOf(cmdline string) (guid.GUID, bool) {
	f := strings.Fields(cmdline)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "--vm-id" {
			id, err := guid.FromString(strings.Trim(f[i+1], "{}"))
			return id, err == nil
		}
	}
	return guid.GUID{}, false
}
