package securemem

import (
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// noSecretMem is set once memfd_secret has failed, so it is not tried again.
var noSecretMem atomic.Bool

// alloc maps n bytes with memfd_secret where the kernel offers it: pages that
// leave the kernel's direct map, so they are in no core dump, cannot be read
// through /proc/pid/mem or ptrace, and are never swapped. Otherwise private
// anonymous memory, locked, left out of core dumps and wiped in a child after
// fork.
func alloc(n int) ([]byte, error) {
	if !noSecretMem.Load() {
		if b, err := allocSecret(n); err == nil {
			noteAlloc(BackendSecretMem, true)
			return b, nil
		}
		noSecretMem.Store(true)
	}
	b, err := unix.Mmap(-1, 0, n, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		return nil, err
	}
	_ = unix.Madvise(b, unix.MADV_DONTDUMP)
	_ = unix.Madvise(b, unix.MADV_WIPEONFORK)
	noteAlloc(BackendLocked, unix.Mlock(b) == nil)
	return b, nil
}

func allocSecret(n int) ([]byte, error) {
	fd, _, errno := unix.Syscall(unix.SYS_MEMFD_SECRET, unix.O_CLOEXEC, 0, 0)
	if errno != 0 {
		return nil, errno
	}
	defer unix.Close(int(fd))
	if err := unix.Ftruncate(int(fd), int64(n)); err != nil {
		return nil, err
	}
	return unix.Mmap(int(fd), 0, n, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
}

func release(b []byte) {
	_ = unix.Munlock(b)
	_ = unix.Munmap(b)
}
