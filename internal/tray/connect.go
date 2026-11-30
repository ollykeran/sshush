package tray

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/platform/wincng"
	"github.com/ollykeran/sshush/internal/sshconfig"
)

// The Connect menu opens ssh to a host in the user's ssh config, or PuTTY with
// a saved session. What it has, and what is run, is worked out here, so it is
// tested on every OS; connect_windows.go runs it.

const (
	maxRecent  = 5
	maxConnect = 40 // of each kind: a menu is no place to look for one of more
)

// connectEmpty is the menu's item when there is nothing to connect to. It says
// why, as a greyed item opens no menu to say it in.
const connectEmpty = "Connect (no hosts in ~/.ssh/config)"

// connectMenu is what the menu has.
type connectMenu struct {
	Recent, Hosts, PuTTY []string
	// More is how many there was no room for.
	More int
}

func (m connectMenu) empty() bool { return len(m.Hosts) == 0 && len(m.PuTTY) == 0 }

func (m connectMenu) equal(o connectMenu) bool {
	return slices.Equal(m.Recent, o.Recent) && slices.Equal(m.Hosts, o.Hosts) && slices.Equal(m.PuTTY, o.PuTTY) && m.More == o.More
}

// connectMenuOf is the menu of the hosts and PuTTY sessions there are. recent
// is the hosts signed in to, the latest first, as known_hosts names them. They
// come from what clients told the agent, so they only choose among the hosts.
func connectMenuOf(hosts []sshconfig.Alias, sessions, recent []string) connectMenu {
	var m connectMenu
	for _, name := range recent {
		for _, h := range hosts {
			if len(m.Recent) < maxRecent && isHost(h, name) && !slices.Contains(m.Recent, h.Name) {
				m.Recent = append(m.Recent, h.Name)
			}
		}
	}
	for _, h := range hosts {
		m.Hosts = append(m.Hosts, h.Name)
	}
	m.PuTTY = slices.Clone(sessions)
	for _, list := range []*[]string{&m.Hosts, &m.PuTTY} {
		slices.SortFunc(*list, func(a, b string) int { return cmp.Compare(strings.ToLower(a), strings.ToLower(b)) })
		if over := len(*list) - maxConnect; over > 0 {
			*list, m.More = (*list)[:maxConnect], m.More+over
		}
	}
	return m
}

// isHost reports whether known_hosts' name is of h: a name, or for a port other
// than 22 "[name]:port".
func isHost(h sshconfig.Alias, name string) bool {
	if rest, ok := strings.CutPrefix(name, "["); ok {
		name, _, _ = strings.Cut(rest, "]")
	}
	return name != "" && (strings.EqualFold(name, h.Name) || strings.EqualFold(name, h.HostName))
}

// recentHosts is the hosts signed in to, the latest first.
func (l *activityLog) recentHosts() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, e := range l.events {
		if e.Op == agent.EventSign && e.Result == agent.ResultOK && e.HostName != "" && !slices.Contains(out, e.HostName) {
			out = append(out, e.HostName)
		}
	}
	return out
}

var errNoTerminal = errors.New("there is no Windows Terminal; choose another terminal in Settings")

// connectCommand is the program and arguments that open ssh to host in
// terminal, a [tray].terminal. look finds a program, or returns "".
func connectCommand(terminal, host string, look func(string) string) ([]string, error) {
	if host == "" || strings.HasPrefix(host, "-") || strings.ContainsAny(host, " \t\r\n;\"'&|<>^%`$") {
		return nil, fmt.Errorf("%q cannot be connected to from here", host)
	}
	if err := config.CheckTerminal(terminal); err != nil {
		return nil, err
	}
	if command, ok := strings.CutPrefix(terminal, config.TerminalCustom); ok {
		args := wincng.SplitCommandLine(strings.TrimSpace(command))
		if len(args) == 0 || strings.Contains(args[0], "%h") {
			return nil, errors.New("the terminal's program cannot be the host")
		}
		for i := range args {
			args[i] = strings.ReplaceAll(args[i], "%h", host)
		}
		program := look(args[0])
		if program == "" {
			return nil, fmt.Errorf("the terminal %q is not there", args[0])
		}
		args[0] = program
		return args, nil
	}
	ssh := look("ssh.exe")
	if ssh == "" {
		return nil, errors.New("there is no ssh on PATH")
	}
	wt := ""
	if terminal != config.TerminalConhost {
		wt = look("wt.exe")
	}
	switch {
	case wt != "":
		return []string{wt, "new-tab", ssh, host}, nil
	case terminal == config.TerminalWT:
		return nil, errNoTerminal
	}
	conhost := look("conhost.exe")
	if conhost == "" {
		return nil, errors.New("there is no conhost on PATH")
	}
	return []string{conhost, ssh, host}, nil
}

// puttyCommand is the program and arguments that open a saved session.
func puttyCommand(session string, look func(string) string) ([]string, error) {
	putty := look("putty.exe")
	if putty == "" {
		return nil, errors.New("PuTTY is not there")
	}
	return []string{putty, "-load", session}, nil
}
