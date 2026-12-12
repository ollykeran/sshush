package tray

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/mobaxterm"
	"github.com/ollykeran/sshush/internal/platform/wincng"
	"github.com/ollykeran/sshush/internal/sshconfig"
)

// The Connections page opens ssh to a host in an ssh config, on Windows or in a
// WSL distro, or a session saved in PuTTY or MobaXterm. What it lists, and what
// is run, is worked out here, so it is tested on every OS; connect_windows.go
// and connections_windows.go run it.

// connectSource is where a connection was found.
type connectSource int

// In the order the page lists them.
const (
	srcWindows connectSource = iota
	srcWSL
	srcPuTTY
	srcMoba
)

// connection is a row of the Connections page.
type connection struct {
	Source connectSource
	Distro string // srcWSL
	Name   string // the alias or session name; a MobaXterm session's folder too
	Host   string // where it goes, as far as is known; "" for PuTTY
	User   string // "" when the config or session says none
	Port   string // "" or "22" for ssh's default

	Socket   string // srcWSL: SSH_AUTH_SOCK there
	Relay    bool   // srcWSL: sshush-wsl-relay serves the socket, not sshush
	Stale    bool   // srcWSL: read before the distro stopped
	Moba     *mobaxterm.Session
	LastUsed time.Time // zero when not signed in to lately
}

// tag says where c was found.
func (c connection) tag() string {
	switch c.Source {
	case srcWSL:
		return "WSL " + c.Distro
	case srcPuTTY:
		return "PuTTY"
	case srcMoba:
		return "MobaXterm"
	}
	return "Windows"
}

// id names c among the rows, to keep it selected as the list is refilled.
func (c connection) id() string { return c.tag() + "\x00" + c.Name }

// wslSource is what a WSL distro set up with sshush has.
type wslSource struct {
	Distro string
	Hosts  []sshconfig.Alias
	Socket string
	Relay  bool
	Stale  bool
}

// connectSources is what each source has, as last read.
type connectSources struct {
	Windows []sshconfig.Alias
	WSL     []wslSource
	PuTTY   []string
	Moba    []mobaxterm.Session
}

func (s connectSources) equal(o connectSources) bool {
	return slices.Equal(s.Windows, o.Windows) && slices.Equal(s.PuTTY, o.PuTTY) &&
		slices.EqualFunc(s.WSL, o.WSL, func(a, b wslSource) bool {
			return a.Distro == b.Distro && a.Socket == b.Socket && a.Relay == b.Relay && a.Stale == b.Stale && slices.Equal(a.Hosts, b.Hosts)
		}) &&
		slices.EqualFunc(s.Moba, o.Moba, func(a, b mobaxterm.Session) bool {
			return a.Label() == b.Label() && a.Host == b.Host && a.User == b.User && a.Port == b.Port
		})
}

// recentHost is a host signed in to: what known_hosts calls it, and the client.
type recentHost struct {
	HostName    string
	Via, Remote string // the client's Via, and Remote, its distro for WSL
	Time        time.Time
}

// recentHosts is the hosts signed in to, the latest first.
func (l *activityLog) recentHosts() []recentHost {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []recentHost
	for _, e := range l.events {
		if e.Op == agent.EventSign && e.Result == agent.ResultOK && e.HostName != "" {
			out = append(out, recentHost{e.HostName, e.Via, e.Remote, e.Time})
		}
	}
	return out
}

// connectionsOf is the rows of what the sources have: those signed in to
// lately first, the latest first, then by source and name.
func connectionsOf(src connectSources, recent []recentHost) []connection {
	var out []connection
	for _, h := range src.Windows {
		out = append(out, connection{Source: srcWindows, Name: h.Name, Host: h.HostName})
	}
	for _, d := range src.WSL {
		for _, h := range d.Hosts {
			out = append(out, connection{Source: srcWSL, Distro: d.Distro, Name: h.Name, Host: h.HostName, Socket: d.Socket, Relay: d.Relay, Stale: d.Stale})
		}
	}
	for _, name := range src.PuTTY {
		out = append(out, connection{Source: srcPuTTY, Name: name})
	}
	for i := range src.Moba {
		s := &src.Moba[i]
		out = append(out, connection{Source: srcMoba, Name: s.Label(), Host: s.Host, User: s.User, Port: s.Port, Moba: s})
	}
	for i := range out {
		out[i].LastUsed = lastUsed(out[i], recent)
	}
	slices.SortStableFunc(out, func(a, b connection) int {
		if c := b.LastUsed.Compare(a.LastUsed); c != 0 {
			return c
		}
		return cmp.Or(
			cmp.Compare(a.Source, b.Source),
			cmp.Compare(strings.ToLower(a.Distro), strings.ToLower(b.Distro)),
			cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)),
		)
	})
	return out
}

// lastUsed is when c was last signed in to, as far as the agent's recent
// events tell. They come from what clients told the agent, so they only choose
// among the rows, and one from a WSL distro only among that distro's.
func lastUsed(c connection, recent []recentHost) time.Time {
	var h sshconfig.Alias
	switch c.Source {
	case srcWindows, srcWSL:
		h = sshconfig.Alias{Name: c.Name, HostName: c.Host}
	case srcMoba:
		h = sshconfig.Alias{Name: c.Host, HostName: c.Host}
	default:
		return time.Time{}
	}
	for _, r := range recent {
		fromWSL := r.Via == agent.ViaWSL
		if fromWSL != (c.Source == srcWSL) || (fromWSL && r.Remote != c.Distro) {
			continue
		}
		if isHost(h, r.HostName) {
			return r.Time
		}
	}
	return time.Time{}
}

// isHost reports whether known_hosts' name is of h: a name, or for a port other
// than 22 "[name]:port".
func isHost(h sshconfig.Alias, name string) bool {
	if rest, ok := strings.CutPrefix(name, "["); ok {
		name, _, _ = strings.Cut(rest, "]")
	}
	return name != "" && (strings.EqualFold(name, h.Name) || strings.EqualFold(name, h.HostName))
}

// connectionsMatching is the rows whose source, name, host or user has text in
// it, in any case.
func connectionsMatching(rows []connection, text string) []connection {
	text = strings.ToLower(strings.TrimSpace(text))
	if text == "" {
		return rows
	}
	var out []connection
	for _, c := range rows {
		for _, s := range []string{c.tag(), c.Name, c.Host, c.User} {
			if strings.Contains(strings.ToLower(s), text) {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

// connectionsColumns heads the list; connectionRow fills it in this order.
var connectionsColumns = []string{"Source", "Name", "Host", "User", "Last used"}

func connectionRow(c connection) []string {
	source, host, used := c.tag(), c.Host, ""
	if c.Stale {
		source += " (stopped)"
	}
	if c.Port != "" && c.Port != "22" {
		host += ":" + c.Port
	}
	if !c.LastUsed.IsZero() {
		used = whenLabel(c.LastUsed)
	}
	return []string{source, c.Name, host, c.User, used}
}

// connectionsEmpty says why there is nothing to list, and where to change it.
func connectionsEmpty(cfg config.TrayConfig) string {
	off := []string{}
	if !cfg.PuTTY {
		off = append(off, "PuTTY")
	}
	if !cfg.MobaXterm {
		off = append(off, "MobaXterm")
	}
	if !cfg.WSL {
		off = append(off, "WSL")
	}
	s := "No hosts in your ssh config"
	if len(off) == 0 {
		return s + ", and no sessions saved in PuTTY or MobaXterm, or hosts in WSL distros set up with sshush."
	}
	return s + ". To list " + joinWords(off) + " too, turn them on in Settings."
}

// joinWords is "a", "a and b", or "a, b and c".
func joinWords(w []string) string {
	if len(w) < 2 {
		return strings.Join(w, "")
	}
	return strings.Join(w[:len(w)-1], ", ") + " and " + w[len(w)-1]
}

// connectionsStatus is the caption under the list.
func connectionsStatus(total, shown int) string {
	switch {
	case total == shown && total == 1:
		return "1 connection."
	case total == shown:
		return fmt.Sprintf("%d connections.", total)
	}
	return fmt.Sprintf("%d of %d connections match.", shown, total)
}

var errNoTerminal = errors.New("there is no Windows Terminal; choose another terminal in Settings")

// checkHost is why host cannot be given to ssh from here, or nil. It must not
// be taken for an option, or be split by a terminal's command line.
func checkHost(host string) error {
	if host == "" || strings.HasPrefix(host, "-") || strings.ContainsAny(host, " \t\r\n;\"'&|<>^%`$") {
		return fmt.Errorf("%q cannot be connected to from here", host)
	}
	return nil
}

// connectCommand is the program and arguments that open ssh to host, an alias
// of the Windows ssh config, in terminal, a [tray].terminal. look finds a
// program, or returns "".
func connectCommand(terminal, host string, look func(string) string) ([]string, error) {
	if err := checkHost(host); err != nil {
		return nil, err
	}
	ssh := look("ssh.exe")
	if ssh == "" {
		return nil, errors.New("there is no ssh on PATH")
	}
	return terminalCommand(terminal, []string{ssh, host}, host, true, look)
}

// terminalCommand is the program and arguments that run argv in terminal.
// host is what %h stands for in a terminal of the user's own; byHost is whether
// such a terminal, with no %c, may run argv as ssh to host.
func terminalCommand(terminal string, argv []string, host string, byHost bool, look func(string) string) ([]string, error) {
	if err := config.CheckTerminal(terminal); err != nil {
		return nil, err
	}
	if command, ok := strings.CutPrefix(terminal, config.TerminalCustom); ok {
		args := wincng.SplitCommandLine(strings.TrimSpace(command))
		if len(args) == 0 || strings.Contains(args[0], "%h") || strings.Contains(args[0], "%c") {
			return nil, errors.New("the terminal's program cannot be the host or the command")
		}
		if !slices.Contains(args, "%c") && !byHost {
			return nil, errors.New("add %c to the terminal's command in Settings, where the command goes, to open this in it")
		}
		var out []string
		for _, a := range args {
			if a == "%c" {
				out = append(out, argv...)
				continue
			}
			out = append(out, strings.ReplaceAll(a, "%h", host))
		}
		program := look(out[0])
		if program == "" {
			return nil, fmt.Errorf("the terminal %q is not there", out[0])
		}
		out[0] = program
		return out, nil
	}
	wt := ""
	if terminal != config.TerminalConhost {
		wt = look("wt.exe")
	}
	switch {
	case wt != "":
		// wt reads ; as the end of a command, unless it is escaped.
		out := []string{wt, "new-tab"}
		for _, a := range argv {
			out = append(out, strings.ReplaceAll(a, ";", `\;`))
		}
		return out, nil
	case terminal == config.TerminalWT:
		return nil, errNoTerminal
	}
	conhost := look("conhost.exe")
	if conhost == "" {
		return nil, errors.New("there is no conhost on PATH")
	}
	return append([]string{conhost}, argv...), nil
}

// puttyCommand is the program and arguments that open a saved session.
func puttyCommand(session string, look func(string) string) ([]string, error) {
	putty := look("putty.exe")
	if putty == "" {
		return nil, errors.New("PuTTY is not there")
	}
	return []string{putty, "-load", session}, nil
}

// mobaCommand is the program and arguments that open a MobaXterm session as
// open, a [tray].mobaxterm_open, says. dropped is what ssh could not be told.
func mobaCommand(terminal, open string, s *mobaxterm.Session, look func(string) string) (args, dropped []string, err error) {
	if open == config.MobaXtermOpenApp {
		moba := look("mobaxterm.exe")
		if moba == "" {
			return nil, nil, errors.New("MobaXterm is not there")
		}
		// A session in a folder is named by its folder too: "lxc\nginx".
		return []string{moba, "-bookmark", s.Label()}, nil, nil
	}
	if err := checkHost(s.Host); err != nil {
		return nil, nil, err
	}
	ssh := look("ssh.exe")
	if ssh == "" {
		return nil, nil, errors.New("there is no ssh on PATH")
	}
	opts, command, dropped := s.SSHArgs()
	argv := append(append([]string{ssh}, opts...), s.Host)
	if command != "" {
		argv = append(argv, command)
	}
	args, err = terminalCommand(terminal, argv, s.Host, false, look)
	return args, dropped, err
}

// wslConnectScript has ssh in a distro use the agent on Windows, starting what
// serves the socket there if need be, then connects. It is $0 sshush-connect,
// $1 the socket, $2 "relay" or "sshush", and $3 the host. It is one line, as
// it passes through a terminal's command line. It reads ~/.profile itself,
// quietly, rather than sh -l: a profile is often written for bash, and dash
// says so for each line ("source: not found") before ssh starts.
const wslConnectScript = `[ -r "$HOME/.profile" ] && . "$HOME/.profile" </dev/null >/dev/null 2>&1; ` +
	`PATH="$HOME/.local/bin:$HOME/go/bin:$HOME/bin:/usr/local/bin:$PATH"; ` +
	`if [ "$2" = relay ]; then "$HOME/.local/bin/sshush-wsl-relay" start --socket "$1" >/dev/null 2>&1; ` +
	`else sshush start --no-color </dev/null >/dev/null 2>&1; fi; ` +
	`export SSH_AUTH_SOCK="$1"; exec ssh -- "$3"`

// distroName is what WSL takes as a distro's name.
var distroName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// wslCommand is the program and arguments that open ssh to an alias of a WSL
// distro's ssh config, in that distro.
func wslCommand(terminal string, c connection, look func(string) string) ([]string, error) {
	if err := checkHost(c.Name); err != nil {
		return nil, err
	}
	if !distroName.MatchString(c.Distro) {
		return nil, fmt.Errorf("%q is not a WSL distro's name", c.Distro)
	}
	if !strings.HasPrefix(c.Socket, "/") || strings.ContainsAny(c.Socket, "\r\n\x00") {
		return nil, fmt.Errorf("%s has no socket for ssh to use; set it up on the WSL page of Settings", c.Distro)
	}
	wsl := look("wsl.exe")
	if wsl == "" {
		return nil, errors.New("there is no wsl.exe")
	}
	mode := "sshush"
	if c.Relay {
		mode = "relay"
	}
	// --exec, so that no shell of WSL's reads the script before sh does.
	argv := []string{wsl, "-d", c.Distro, "--cd", "~", "--exec", "sh", "-c", wslConnectScript, "sshush-connect", c.Socket, mode, c.Name}
	return terminalCommand(terminal, argv, c.Name, false, look)
}

// openCommand is the program and arguments that open c. dropped names what
// a MobaXterm session had that ssh could not be told.
func openCommand(cfg config.TrayConfig, c connection, look func(string) string) (args, dropped []string, err error) {
	switch c.Source {
	case srcWSL:
		args, err = wslCommand(cfg.Terminal, c, look)
	case srcPuTTY:
		args, err = puttyCommand(c.Name, look)
	case srcMoba:
		if c.Moba == nil {
			return nil, nil, errors.New("the session is gone")
		}
		return mobaCommand(cfg.Terminal, cfg.MobaXtermOpen, c.Moba, look)
	default:
		args, err = connectCommand(cfg.Terminal, c.Name, look)
	}
	return args, nil, err
}

// encodeWSLHosts keeps what WSL distros had, to list while they are stopped.
func encodeWSLHosts(ws []wslSource) []byte {
	b, _ := json.Marshal(ws)
	return b
}

// decodeWSLHosts is what encodeWSLHosts kept, all of it stale, as the distros
// have not been read since.
func decodeWSLHosts(b []byte) []wslSource {
	var ws []wslSource
	if json.Unmarshal(b, &ws) != nil {
		return nil
	}
	ws = slices.DeleteFunc(ws, func(w wslSource) bool { return !distroName.MatchString(w.Distro) })
	for i := range ws {
		ws[i].Stale = true
	}
	return ws
}

// nextWSLHosts is what to list of each installed distro: what was read just
// now of those that run, and what was last read of the others.
func nextWSLHosts(installed []string, read map[string]wslSource, last []wslSource, running []string) []wslSource {
	var out []wslSource
	for _, name := range installed {
		if w, ok := read[name]; ok {
			out = append(out, w)
			continue
		}
		if slices.Contains(running, name) {
			continue // it runs, and is not set up, or has no hosts
		}
		if i := slices.IndexFunc(last, func(w wslSource) bool { return w.Distro == name }); i >= 0 {
			w := last[i]
			w.Stale = true
			out = append(out, w)
		}
	}
	return out
}
