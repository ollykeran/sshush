package harden

import "golang.org/x/sys/unix"

// denyAttach keeps debuggers, and so the user's other programs, from
// attaching to the process (PT_DENY_ATTACH). Not in a memdump build, whose
// test reads the daemon's memory.
func denyAttach() error {
	if memdump {
		return nil
	}
	return unix.PtraceDenyAttach()
}
