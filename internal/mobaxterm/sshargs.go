package mobaxterm

import (
	"strings"
)

// SSHArgs is how OpenSSH opens s: the options, which go before the host,
// and the command, which goes after it ("" for a shell). Dropped names what
// ssh has no way to carry over, in words for the user.
func (s Session) SSHArgs() (opts []string, command string, dropped []string) {
	if s.Port != "" && s.Port != "22" {
		if plain(s.Port) {
			opts = append(opts, "-p", s.Port)
		} else {
			dropped = append(dropped, "port")
		}
	}
	if s.User != "" {
		if plain(s.User) {
			opts = append(opts, "-l", s.User)
		} else {
			dropped = append(dropped, "user name")
		}
	}
	if s.X11 {
		opts = append(opts, "-X")
	}
	if s.Compression {
		opts = append(opts, "-C")
	}
	if s.AgentForwarding {
		opts = append(opts, "-A")
	}
	if s.Key != "" {
		// ssh cannot read PuTTY's keys; sshush can hold the same key.
		if strings.HasSuffix(strings.ToLower(s.Key), ".ppk") {
			dropped = append(dropped, "PuTTY key file (the agent's keys are offered)")
		} else {
			opts = append(opts, "-i", s.Key)
		}
	}

	var jumps []string
	switch s.ProxyType {
	case ProxyNone:
	case ProxySSHForward:
		if hop, ok := jump(Hop{s.ProxyHost, s.ProxyPort, s.ProxyUser}); ok {
			jumps = append(jumps, hop)
		} else {
			dropped = append(dropped, "SSH proxy")
		}
	case ProxyLocal, ProxySSHCommand:
		if c := proxyCommand(s.ProxyCommand); c != "" {
			opts = append(opts, "-o", "ProxyCommand="+c)
		} else {
			dropped = append(dropped, "proxy command")
		}
	case ProxySOCKS4, ProxySOCKS5:
		dropped = append(dropped, "SOCKS proxy")
	case ProxyHTTP:
		dropped = append(dropped, "HTTP proxy")
	default:
		dropped = append(dropped, "proxy")
	}
	for _, g := range s.Gateways {
		if hop, ok := jump(g); ok {
			jumps = append(jumps, hop)
		} else {
			dropped = append(dropped, "gateway "+g.Host)
		}
	}
	if len(jumps) > 0 {
		opts = append(opts, "-J", strings.Join(jumps, ","))
	}
	if s.GatewayKeys {
		dropped = append(dropped, "gateway keys (the agent's keys are offered)")
	}
	if s.Command != "" {
		opts = append(opts, "-t")
	}
	return opts, s.Command, dropped
}

// jump is a hop as -J has it: [user@]host[:port].
func jump(h Hop) (string, bool) {
	if !plain(h.Host) || (h.User != "" && !plain(h.User)) || (h.Port != "" && !plain(h.Port)) {
		return "", false
	}
	out := h.Host
	if strings.Contains(out, ":") { // an IPv6 address
		out = "[" + out + "]"
	}
	if h.User != "" {
		out = h.User + "@" + out
	}
	if h.Port != "" && h.Port != "22" {
		out += ":" + h.Port
	}
	return out, true
}

// proxyCommand is MobaXterm's proxy command as ssh's ProxyCommand: its
// %host, %port and %user are ssh's %h, %p and %r. One with %pass has no
// equivalent, and is "".
func proxyCommand(c string) string {
	c = strings.TrimSpace(c)
	if c == "" || strings.Contains(c, "%pass") || strings.ContainsAny(c, "\r\n") {
		return ""
	}
	return strings.NewReplacer("%host", "%h", "%port", "%p", "%user", "%r").Replace(c)
}

// Plain reports whether s can be given to ssh as a host, user or port: not
// taken for an option, and nothing a shell or a terminal's command line reads.
func Plain(s string) bool { return plain(s) }

func plain(s string) bool {
	return s != "" && s[0] != '-' && !strings.ContainsAny(s, " \t\r\n;\"'&|<>^%`$,@")
}
