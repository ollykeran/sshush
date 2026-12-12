//go:build !windows && !linux

// Package harden makes sshush's processes harder to read for other programs
// of the same user: the daemon's (Process), and those of the programs that
// handle passphrases on their way to it (Client). It is no barrier to root.
package harden

import (
	"errors"

	"golang.org/x/sys/unix"
)

// Process hardens this process, for the rest of its life: no core dumps,
// and on macOS no debugger may attach to it.
func Process() error {
	return errors.Join(unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}), denyAttach())
}

// Client hardens the process of a program that handles secrets on their way
// to the daemon, as Process does.
func Client() error { return Process() }
