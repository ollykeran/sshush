package transport

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// sioAFUnixGetPeerPID is SIO_AF_UNIX_GETPEERPID.
const sioAFUnixGetPeerPID = 0x58000100

// PeerPID returns the process that connected conn, a named pipe or Unix socket
// connection this process accepted.
func PeerPID(conn net.Conn) (uint32, error) {
	// go-winio does not export its connection type, only this method on it.
	if f, ok := conn.(interface{ Fd() uintptr }); ok {
		var pid uint32
		if err := windows.GetNamedPipeClientProcessId(windows.Handle(f.Fd()), &pid); err != nil {
			return 0, fmt.Errorf("transport: pipe client: %w", err)
		}
		return pid, nil
	}
	sc, ok := conn.(syscall.Conn)
	if !ok || conn.LocalAddr().Network() != "unix" {
		return 0, errors.New("transport: connection has no peer process to ask about")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var pid, n uint32
	var ioErr error
	err = raw.Control(func(fd uintptr) {
		ioErr = windows.WSAIoctl(windows.Handle(fd), sioAFUnixGetPeerPID, nil, 0,
			(*byte)(unsafe.Pointer(&pid)), uint32(unsafe.Sizeof(pid)), &n, nil, 0)
	})
	if err == nil {
		err = ioErr
	}
	if err != nil {
		return 0, fmt.Errorf("transport: socket client: %w", err)
	}
	return pid, nil
}

// processExe is pid's program: its full path or, when the process may not be
// opened, the file name the system's list of processes gives it. That is so of
// one started under another logon of the same account, such as a WSL session a
// scheduled task started, whose sshush relay would otherwise be nameless. Only
// the account and SYSTEM may reach the agent at all (see ownerOnlySDDL), so the
// name tells nothing apart that the path would not.
func processExe(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return processName(pid)
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return processName(pid)
	}
	return windows.UTF16ToString(buf[:n])
}

// processName is the file name of pid's program from the system's list of
// processes, which needs no access to the process itself, or "".
func processName(pid uint32) string {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(snap)
	e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if e.ProcessID == pid {
			return windows.UTF16ToString(e.ExeFile[:])
		}
	}
	return ""
}

// userNames caches account names by SID: looking one up can mean asking a
// domain controller, and the answer is nearly always the current user.
var userNames sync.Map

func processUser(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var token windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token); err != nil {
		return ""
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return ""
	}
	sid := user.User.Sid.String()
	if name, ok := userNames.Load(sid); ok {
		return name.(string)
	}
	name := sid
	if account, domain, _, err := user.User.Sid.LookupAccount(""); err == nil {
		name = account
		if domain != "" {
			name = domain + `\` + account
		}
	}
	userNames.Store(sid, name)
	return name
}
