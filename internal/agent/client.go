package agent

import (
	"net"
	"os"
	"strings"
	"sync"

	"github.com/ollykeran/sshush/internal/transport"
)

// Ways a request reaches the agent, for [Client.Via].
const (
	ViaPipe      = "pipe"
	ViaUnix      = "unix"
	ViaPageant   = "pageant"
	ViaCygwin    = "cygwin"
	ViaWSL       = "wsl"
	ViaForwarded = "forwarded"
)

// Client is who a request came from, as far as it could be found out. It says
// who to show the user; it is no proof of anything. Processes of the same user
// can lie about themselves in several of the ways it is learned.
type Client struct {
	Via  string `json:"via"`
	PID  uint32 `json:"pid,omitempty"` // in the distro, for ViaWSL
	Exe  string `json:"exe,omitempty"`
	User string `json:"user,omitempty"`
	// Remote is where the client is when it is not on this machine proper:
	// the distro for ViaWSL, the fingerprint of the host the agent is
	// forwarded to for ViaForwarded.
	Remote string `json:"remote,omitempty"`
}

// ClientOf identifies the process that connected conn, accepted from the
// agent's own pipe or socket.
func ClientOf(conn net.Conn) Client {
	via := ViaPipe
	if a := conn.LocalAddr(); a != nil && a.Network() == "unix" {
		via = ViaUnix
	}
	return ClientFor(via, transport.PeerOf(conn))
}

// ClientFor is the Client for process p, reached through via.
func ClientFor(via string, p transport.Peer) Client {
	return Client{Via: via, PID: p.PID, Exe: p.Exe, User: p.User}
}

// App is the file name of the client's program, whichever system's path Exe
// is, or "" when it is not known.
func (c Client) App() string {
	return c.Exe[strings.LastIndexAny(c.Exe, `/\`)+1:]
}

var ownExe = sync.OnceValue(func() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return exe
})

// isSSHush reports whether the client is one of sshush's own programs. An ssh
// that forwards the agent never is, which is what this is asked for: an ssh
// too old to announce forwarding (before OpenSSH 8.9) is kept out by it too.
// A client whose program is not known is not.
func (c Client) isSSHush() bool {
	if c.Via != ViaWSL && c.Exe != "" && c.Exe == ownExe() {
		return true
	}
	return strings.HasPrefix(strings.ToLower(c.App()), "sshush")
}

// isTray reports whether the client is the tray, which asks what the agent
// holds every few seconds.
func (c Client) isTray() bool {
	return strings.HasPrefix(strings.ToLower(c.App()), "sshush-tray")
}
