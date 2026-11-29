//go:build !windows

package securemem

import "golang.org/x/sys/unix"

func alloc(n int) ([]byte, error) {
	b, err := unix.Mmap(-1, 0, n, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		return nil, err
	}
	_ = unix.Mlock(b)
	return b, nil
}

func release(b []byte) {
	_ = unix.Munlock(b)
	_ = unix.Munmap(b)
}
