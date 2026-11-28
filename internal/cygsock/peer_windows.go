package cygsock

import (
	"encoding/binary"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetExtendedTcpTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

const tcpTableOwnerPIDConnections = 4 // TCP_TABLE_OWNER_PID_CONNECTIONS

// tcpRow is MIB_TCPROW_OWNER_PID. Addresses and ports are in network order.
type tcpRow struct {
	state      uint32
	localAddr  [4]byte
	localPort  [4]byte
	remoteAddr [4]byte
	remotePort [4]byte
	pid        uint32
}

// PeerPID returns the process at the far end of conn, a loopback connection
// Serve accepted, or 0 when Windows does not say: it is the one whose end of
// the connection is the other way round. The pid in the handshake is no use
// for this, being Cygwin's own.
func PeerPID(conn net.Conn) uint32 {
	local, ok1 := conn.LocalAddr().(*net.TCPAddr)
	remote, ok2 := conn.RemoteAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return 0
	}
	// The table can grow between being measured and being read.
	size := uint32(16 << 10)
	for range 5 {
		buf := make([]uint32, size/4+1)
		size = uint32(len(buf) * 4)
		r, _, _ := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0,
			windows.AF_INET, tcpTableOwnerPIDConnections, 0)
		if windows.Errno(r) == windows.ERROR_INSUFFICIENT_BUFFER {
			continue
		}
		if r != 0 {
			return 0
		}
		rowWords := int(unsafe.Sizeof(tcpRow{}) / 4)
		for i := range int(buf[0]) {
			at := 1 + i*rowWords
			if at+rowWords > len(buf) {
				break
			}
			row := (*tcpRow)(unsafe.Pointer(&buf[at]))
			if int(binary.BigEndian.Uint16(row.localPort[:])) == remote.Port &&
				int(binary.BigEndian.Uint16(row.remotePort[:])) == local.Port &&
				net.IP(row.localAddr[:]).Equal(remote.IP) && net.IP(row.remoteAddr[:]).Equal(local.IP) {
				return row.pid
			}
		}
		return 0
	}
	return 0
}
