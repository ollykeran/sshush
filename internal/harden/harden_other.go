//go:build !windows && !linux

// Package harden makes the daemon's process harder to read for other programs
// of the same user. It is no barrier to root.
package harden

import "golang.org/x/sys/unix"

// Process hardens this process, for the rest of its life: no core dumps.
func Process() error { return unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}) }
