package securemem

import (
	"errors"
	"os"
	"runtime/debug"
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
//
// memfd_secret's pages count against RLIMIT_MEMLOCK when first touched, and
// one past the limit is a SIGBUS then, which would end the process: they are
// touched here, where a fault can be caught. Big blocks (Argon2's) do not use
// it, so the limit is left for the small secrets.
func alloc(n int) ([]byte, error) {
	if n <= secretMemMax && !noSecretMem.Load() {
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

// secretMemMax is the largest allocation memfd_secret is used for.
const secretMemMax = 64 << 10

func allocSecret(n int) ([]byte, error) {
	fd, _, errno := unix.Syscall(unix.SYS_MEMFD_SECRET, unix.O_CLOEXEC, 0, 0)
	if errno != 0 {
		return nil, errno
	}
	defer unix.Close(int(fd))
	if err := unix.Ftruncate(int(fd), int64(n)); err != nil {
		return nil, err
	}
	b, err := unix.Mmap(int(fd), 0, n, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, err
	}
	if !touch(b) {
		_ = unix.Munmap(b)
		return nil, errNoPages
	}
	return b, nil
}

var errNoPages = errors.New("securemem: memfd_secret has no pages to give")

// touch writes to each page of b, reporting false if that faults.
func touch(b []byte) (ok bool) {
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	page := os.Getpagesize()
	for i := 0; i < len(b); i += page {
		b[i] = 0
	}
	return true
}

func release(b []byte) {
	_ = unix.Munlock(b)
	_ = unix.Munmap(b)
}
