//go:build memdump

package harden

// memdump is set in builds for the memory dump test (test/e2e, tag memdump),
// which must read the daemon's memory: they leave the process readable by the
// user. Release builds never have the tag.
const memdump = true
