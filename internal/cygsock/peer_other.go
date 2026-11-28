//go:build !windows

package cygsock

import "net"

// PeerPID is not known off Windows, where there is no Cygwin.
func PeerPID(net.Conn) uint32 { return 0 }
