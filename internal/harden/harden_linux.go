// Package harden makes sshush's processes harder to read for other programs
// of the same user: the daemon's (Process), and those of the programs that
// handle passphrases on their way to it (Client). It is no barrier to root.
package harden

import (
	"errors"

	"golang.org/x/sys/unix"
)

// Process hardens this process, for the rest of its life: no core dumps, and
// no reading its memory or attaching to it.
func Process() error {
	if memdump {
		// Any process of the user may read this one, so the dump test can,
		// though it did not start it.
		return unix.Prctl(unix.PR_SET_PTRACER, ^uintptr(0), 0, 0, 0)
	}
	return errors.Join(
		unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}),
		unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0))
}

// Client hardens the process of a program that handles secrets on their way
// to the daemon: no core dumps. Not PR_SET_DUMPABLE, which would hand its
// /proc entries to root, and so keep the daemon from telling which program
// asks (approval, the log). Attaching to it is left to Yama's ptrace_scope.
func Client() error { return unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}) }
