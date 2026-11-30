// Package harden makes the daemon's process harder to read for other programs
// of the same user. It is no barrier to root.
package harden

import (
	"errors"

	"golang.org/x/sys/unix"
)

// Process hardens this process, for the rest of its life: no core dumps, and
// no reading its memory or attaching to it.
func Process() error {
	return errors.Join(
		unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}),
		unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0))
}
