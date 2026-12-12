package securemem

import "golang.org/x/sys/unix"

// zeroWired has the kernel zero b's pages when they are unwired, as well as
// Free does.
func zeroWired(b []byte) { _ = unix.Madvise(b, unix.MADV_ZERO_WIRED_PAGES) }
