package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"
	"github.com/ollykeran/sshush/internal/bridge"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/version"
)

// Distro is how sshush stands in a WSL distro.
type Distro struct {
	Name string
	// Err is why the distro could not be asked; the rest is then unknown.
	Err error
	// Version is the sshush installed there, "" for none.
	Version string
	// Relay is the version of the sshush-wsl-relay that 'sshush wsl setup' puts
	// there, "" for none.
	Relay string
	// Transport is how its relay last reached Windows, "" when that is not known.
	Transport string
	// Type is [agent].type in its config, "" when it has no config.
	Type string
	// Answers reports whether ssh there reaches an agent on the config's socket.
	Answers bool
	// Home is $HOME there, and Socket the socket ssh there is to use, as the
	// distro names them; "" when not known.
	Home, Socket string
	// SSHConfig is the file ~/.ssh/config is there, links followed, which
	// Windows cannot follow from outside; "" when there is none.
	SSHConfig string
}

// IsUserDistro reports whether the WSL distro name is one somebody works in,
// and not the machinery of Docker Desktop or Podman.
func IsUserDistro(name string) bool {
	return name != "" && !strings.HasPrefix(name, "docker-desktop") && !strings.HasPrefix(name, "podman-machine")
}

// Ready reports whether the distro uses the agent on Windows.
func (d Distro) Ready() bool {
	return d.Err == nil && d.Answers && (d.Type == config.AgentTypeWindows || d.usesRelay())
}

// UsesRelay reports whether sshush-wsl-relay serves the distro's socket, not
// an sshush there.
func (d Distro) UsesRelay() bool { return d.usesRelay() }

// usesRelay reports whether the distro relies on sshush-wsl-relay. Where there
// is an sshush with a config, that says what the distro does.
func (d Distro) usesRelay() bool { return d.Relay != "" && d.Type == "" }

// InstalledVersion is the version of what relays to Windows there, or would.
func (d Distro) InstalledVersion() string {
	if d.usesRelay() || d.Version == "" {
		return d.Relay
	}
	return d.Version
}

// NeedsRelay reports whether setting it up means giving it sshush-wsl-relay.
func (d Distro) NeedsRelay() bool { return d.Version == "" }

// CanSetUp reports whether there is something to set up there: with
// [SetUpDistro], or with package wslsetup when [Distro.NeedsRelay].
func (d Distro) CanSetUp() bool {
	if d.Err != nil || (d.Type != "" && d.Type != config.AgentTypeWindows) {
		return false
	}
	if d.NeedsRelay() {
		return d.Type == "" && (!d.Ready() || d.Relay != version.Version)
	}
	return !d.Ready()
}

// State says how sshush stands there, and what is missing, in a few words.
func (d Distro) State() string {
	by := ""
	if d.Transport != "" {
		by = " by " + d.Transport
	}
	v := d.InstalledVersion()
	switch {
	case d.Err != nil:
		return "could not be asked: " + d.Err.Error()
	case v == "" && d.Type != "":
		return "has an sshush config, but sshush is not installed in it"
	case v == "":
		return "is not set up"
	case d.Type == "" && !d.usesRelay():
		return "sshush " + v + ", not set up"
	case d.Type != config.AgentTypeWindows && !d.usesRelay():
		return fmt.Sprintf("sshush %s has an agent of its own there ([agent].type = %q); to share this one, set it to \"windows\"", v, d.Type)
	case !d.Answers:
		return "sshush " + v + ", but its relay does not answer"
	case v != version.Version:
		return fmt.Sprintf("uses this agent%s, but with sshush %s; this is %s", by, v, version.Version)
	}
	return "uses this agent" + by + " (sshush " + v + ")"
}

// probeScript reports on sshush in a distro. It only looks: --version is
// answered before sshush does any first-run setup. It is read from stdin, as
// wsl.exe would rewrite parts of it in an argument.
const probeScript = `PATH="$HOME/.local/bin:$HOME/go/bin:$HOME/bin:/usr/local/bin:$PATH"
echo "home $HOME"
c=$(readlink -f "$HOME/.ssh/config" 2>/dev/null) && [ -f "$c" ] && echo "sshconfig $c"
echo "version $(command sshush --version 2>/dev/null)"
r="$HOME/.local/bin/sshush-wsl-relay"
[ -x "$r" ] && echo "relay $("$r" version 2>/dev/null)"
f="${XDG_CONFIG_HOME:-$HOME/.config}/sshush/config.toml"
s=$(sed -n 's/^[[:space:]]*socket_path[[:space:]]*=[[:space:]]*["'\'']\([^"'\'']*\).*/\1/p' "$f" 2>/dev/null | head -n 1)
case "$s" in
"~/"*) s="$HOME/${s#??}" ;;
esac
[ -z "$s" ] && [ -x "$r" ] && s="$HOME/.ssh/sshush-windows.sock"
if [ -n "$s" ]; then
echo "socket $s"
a=2
if [ -x "$r" ] && "$r" status --socket "$s" >/dev/null 2>&1; then
a=0
else
# 1 is an agent with no keys, and also one that hangs up, as a relay does when
# there is nothing behind it.
o=$(SSH_AUTH_SOCK="$s" ssh-add -l 2>/dev/null)
case "$?$o" in
0*|1The\ agent\ has\ no*) a=0 ;;
esac
fi
echo "answers $a"
[ -r "$s.relay.json" ] && echo "status $(tr -d '\n' <"$s.relay.json")"
fi
echo config
cat "$f" 2>/dev/null
exit 0
`

// Distros asks each WSL distro in names how sshush stands there. Asking one
// that is not running starts it.
func Distros(ctx context.Context, sys System, names []string) []Distro {
	out := make([]Distro, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Go(func() {
			said, err := sys.Output(ctx, probeScript, "wsl.exe", "-d", name, "--", "sh", "-l", "-s")
			if ctx.Err() != nil {
				err = errors.New("it did not answer in time")
			}
			out[i] = parseProbe(name, said)
			out[i].Err = err
		})
	}
	wg.Wait()
	return out
}

func parseProbe(name, said string) Distro {
	d := Distro{Name: name}
	head, conf, _ := strings.Cut(strings.ReplaceAll(said, "\r\n", "\n"), "\nconfig\n")
	for _, line := range strings.Split(head, "\n") {
		f := strings.Fields(line)
		switch {
		case strings.HasPrefix(line, "home /"):
			d.Home = strings.TrimPrefix(line, "home ")
		case strings.HasPrefix(line, "sshconfig /"):
			d.SSHConfig = strings.TrimPrefix(line, "sshconfig ")
		case strings.HasPrefix(line, "socket /"):
			d.Socket = strings.TrimPrefix(line, "socket ")
		case len(f) >= 3 && f[0] == "version" && f[1] == "sshush":
			d.Version = f[2]
		case len(f) == 3 && f[0] == "relay":
			d.Relay = f[2]
		case len(f) > 1 && f[0] == "status":
			var s bridge.Status
			if json.Unmarshal([]byte(strings.TrimPrefix(line, "status ")), &s) == nil {
				d.Transport = s.Transport
			}
		case len(f) == 2 && f[0] == "answers":
			d.Answers = f[1] == "0"
		}
	}
	var doc struct {
		Agent struct {
			Type string `toml:"type"`
		} `toml:"agent"`
	}
	if _, err := toml.Decode(conf, &doc); err == nil {
		d.Type = doc.Agent.Type
	}
	if d.Type == "" && strings.TrimSpace(conf) != "" {
		d.Type = "unreadable" // there is a config, so setting up must leave it be
	}
	return d
}

// setUpScript writes a config that relays to Windows, if there is none, and
// starts the relay. 'sshush start' adds its line to the shell's startup file.
const setUpScript = `PATH="$HOME/.local/bin:$HOME/go/bin:$HOME/bin:/usr/local/bin:$PATH"
d="${XDG_CONFIG_HOME:-$HOME/.config}/sshush"
if [ ! -e "$d/config.toml" ]; then
mkdir -p "$d" || exit 1
printf '[agent]\ntype = "windows"\nsocket_path = "~/.ssh/sshush-windows.sock"\n' >"$d/config.toml" || exit 1
mkdir -p -m 700 "$HOME/.ssh" || exit 1
fi
sshush start --no-color </dev/null 2>&1
`

// SetUpDistro has the WSL distro name use the agent on Windows. sshush must be
// installed there, and a config it has already is left as it is.
func SetUpDistro(ctx context.Context, sys System, name string) error {
	said, err := sys.Output(ctx, setUpScript, "wsl.exe", "-d", name, "--", "sh", "-l", "-s")
	if err != nil {
		if said = strings.Join(strings.Fields(said), " "); said != "" {
			return fmt.Errorf("%s: %s", name, said)
		}
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func (e *env) wslDistros(ctx context.Context) Result {
	if !e.windows() {
		return skip("Windows only")
	}
	if _, err := e.sys.LookPath("wsl.exe"); err != nil {
		return skip("WSL is not installed")
	}
	// Only those that run: looking must not start the others.
	names := Running(ctx, e.sys)
	if len(names) == 0 {
		return skip("no distro is running")
	}
	status := OK
	var lines []string
	setUp := false
	var relays []string
	for _, d := range Distros(ctx, e.sys, names) {
		if (d.Type == config.AgentTypeWindows || d.usesRelay()) && (!d.Ready() || d.InstalledVersion() != version.Version) {
			status = Warn
			if d.usesRelay() {
				relays = append(relays, "'sshush wsl setup "+d.Name+"'")
			}
		}
		setUp = setUp || (d.Type == config.AgentTypeWindows && !d.Answers)
		lines = append(lines, d.Name+": "+d.State())
	}
	r := Result{Status: status, Detail: strings.Join(lines, "; ")}
	if setUp {
		r.Detail += ". 'sshush start' in the distro starts its relay"
	}
	if len(relays) > 0 {
		r.Detail += ". " + strings.Join(relays, " and ") + " puts this version there and starts it"
	}
	return r
}

// Running is the distros that run, less those of Docker Desktop and Podman.
func Running(ctx context.Context, sys System) []string {
	said, err := sys.Output(ctx, "", "wsl.exe", "--list", "--running", "--quiet")
	if err != nil {
		return nil
	}
	var names []string
	for _, line := range strings.Split(said, "\n") {
		if n := strings.TrimSpace(line); IsUserDistro(n) {
			names = append(names, n)
		}
	}
	return names
}

// wslRelay is for an sshush in a distro: how it reaches Windows, and whether
// the two are the same version.
func (e *env) wslRelay(context.Context) Result {
	if !e.Config.RelaysToWindows() {
		return skip("this sshush does not relay to Windows")
	}
	data, err := e.sys.ReadFile(bridge.StatusPath(e.SocketPath))
	if err != nil {
		return skip("the relay has not carried anything yet")
	}
	var s bridge.Status
	if err := json.Unmarshal(data, &s); err != nil {
		return skip("the relay's status cannot be read")
	}
	windows := s.Windows
	if a := e.agent(); windows == "" && a.VersionErr == nil {
		windows = a.Version
	}
	if advice := bridge.SkewAdvice(s.Version, windows, "install "+windows+" from "+bridge.ReleasesURL); advice != nil {
		return warn("it relays by %s; %s", s.Transport, strings.Join(advice, "; "))
	}
	switch s.Transport {
	case bridge.TransportExec:
		if e.Config.WindowsTransport != bridge.TransportExec {
			return warn("it starts an sshush.exe for each connection, which is slow: the sshush on Windows may be too old for more")
		}
	case "none":
		return warn("nothing that [agent].windows_transport = %q allows works", e.Config.WindowsTransport)
	}
	return ok("it relays by %s", s.Transport)
}
