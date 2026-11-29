// Package bridge lets an sshush inside WSL use the agent of the sshush on the
// Windows side, so one daemon, one vault and one unlock serve both.
//
// Neither a named pipe nor a Unix socket crosses the WSL boundary, but two
// things do. A Linux process can start a Windows one and talk to it over its
// stdin and stdout, and under WSL2 it can connect to a Hyper-V socket (see
// package hvsock). So the Linux daemon listens on a Unix socket as it always
// does, and passes each connection on, once the client has spoken on it:
//
//   - over a Hyper-V socket to the agent itself,
//   - over the stdin and stdout of one "sshush.exe relay --mux", which connects
//     to the agent's pipe for each, or
//   - to an "sshush.exe relay" of its own, when the sshush on Windows knows
//     neither.
//
// The first two carry many connections over one stream, with the protocol in
// mux.go. The agent protocol passes through untouched, and nothing on the
// Linux side holds a key or an unlock: the agent is the one on Windows.
package bridge
