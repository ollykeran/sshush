package transport

import "golang.org/x/sys/unix"

func parentLookup() func(uint32) uint32 {
	return func(pid uint32) uint32 {
		info, err := unix.SysctlKinfoProc("kern.proc.pid", int(pid))
		if err != nil {
			return 0
		}
		return uint32(info.Eproc.Ppid)
	}
}
