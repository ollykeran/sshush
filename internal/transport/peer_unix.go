//go:build !windows

package transport

import (
	"errors"
	"net"
	"syscall"
)

// PeerPID returns the process that connected conn, a Unix socket connection
// this process accepted.
func PeerPID(conn net.Conn) (uint32, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok || conn.LocalAddr().Network() != "unix" {
		return 0, errors.New("transport: connection has no peer process to ask about")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var pid uint32
	var sockErr error
	if err := raw.Control(func(fd uintptr) { pid, sockErr = socketPeerPID(int(fd)) }); err != nil {
		return 0, err
	}
	return pid, sockErr
}
