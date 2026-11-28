package transport

import (
	"bytes"
	"fmt"
	"os/user"
	"strconv"

	"golang.org/x/sys/unix"
)

func socketPeerPID(fd int) (uint32, error) {
	pid, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	if err != nil {
		return 0, fmt.Errorf("transport: socket client: %w", err)
	}
	return uint32(pid), nil
}

// processExe reads the program's path out of kern.procargs2: argc, as 32
// bits, then the path, ended by a NUL.
func processExe(pid uint32) string {
	b, err := unix.SysctlRaw("kern.procargs2", int(pid))
	if err != nil || len(b) < 4 {
		return ""
	}
	path, _, ok := bytes.Cut(b[4:], []byte{0})
	if !ok {
		return ""
	}
	return string(path)
}

func processUser(pid uint32) string {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", int(pid))
	if err != nil {
		return ""
	}
	id := strconv.FormatUint(uint64(info.Eproc.Ucred.Uid), 10)
	if u, err := user.LookupId(id); err == nil {
		return u.Username
	}
	return id
}
