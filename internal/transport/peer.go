package transport

import "net"

// Peer is the process at the far end of a local connection. Fields that could
// not be found out are zero: the process may have gone, or belong to somebody
// this one may not ask about.
type Peer struct {
	PID  uint32
	Exe  string // full path of its program; on Windows, only its file name when the process may not be opened
	User string // account it runs as
}

// PeerOf identifies the process that connected conn, which was accepted from a
// listener made by [Listen].
func PeerOf(conn net.Conn) Peer {
	pid, err := PeerPID(conn)
	if err != nil {
		return Peer{}
	}
	return PeerProcess(pid)
}

// PeerProcess identifies the process pid.
func PeerProcess(pid uint32) Peer {
	if pid == 0 {
		return Peer{}
	}
	return Peer{PID: pid, Exe: processExe(pid), User: processUser(pid)}
}

// ServerOf identifies the process serving conn, which Dial returned. Only a
// named pipe's can be told.
func ServerOf(conn net.Conn) Peer { return PeerProcess(serverPID(conn)) }
