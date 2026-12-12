//go:build !windows

package securemem

// Native runs f. Only on Windows do the system calls that handle secrets
// (CNG) leave them on a thread's own stack.
func Native(f func()) { f() }
