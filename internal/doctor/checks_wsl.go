package doctor

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"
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
	// Type is [agent].type in its config, "" when it has no config.
	Type string
	// Answers reports whether ssh there reaches an agent on the config's socket.
	Answers bool
}

// IsUserDistro reports whether the WSL distro name is one somebody works in,
// and not the machinery of Docker Desktop or Podman.
func IsUserDistro(name string) bool {
	return name != "" && !strings.HasPrefix(name, "docker-desktop") && !strings.HasPrefix(name, "podman-machine")
}

// Ready reports whether the distro uses the agent on Windows.
func (d Distro) Ready() bool { return d.Err == nil && d.Type == config.AgentTypeWindows && d.Answers }

// CanSetUp reports whether [SetUpDistro] has something to do there.
func (d Distro) CanSetUp() bool {
	return d.Err == nil && d.Version != "" && !d.Ready() && (d.Type == "" || d.Type == config.AgentTypeWindows)
}

// State says how sshush stands there, and what is missing, in a few words.
func (d Distro) State() string {
	switch {
	case d.Err != nil:
		return "could not be asked: " + d.Err.Error()
	case d.Version == "":
		return "sshush is not installed in it"
	case d.Type == "":
		return "sshush " + d.Version + ", not set up"
	case d.Type != config.AgentTypeWindows:
		return fmt.Sprintf("sshush %s has an agent of its own there ([agent].type = %q); to share this one, set it to \"windows\"", d.Version, d.Type)
	case !d.Answers:
		return "sshush " + d.Version + ", but its relay does not answer"
	case d.Version != version.Version:
		return fmt.Sprintf("uses this agent, but with sshush %s; this is %s", d.Version, version.Version)
	}
	return "uses this agent (sshush " + d.Version + ")"
}

// probeScript reports on sshush in a distro. It only looks: --version is
// answered before sshush does any first-run setup. It is read from stdin, as
// wsl.exe would rewrite parts of it in an argument.
const probeScript = `PATH="$HOME/.local/bin:$HOME/go/bin:$HOME/bin:/usr/local/bin:$PATH"
echo "version $(sshush --version 2>/dev/null)"
f="${XDG_CONFIG_HOME:-$HOME/.config}/sshush/config.toml"
s=$(sed -n 's/^[[:space:]]*socket_path[[:space:]]*=[[:space:]]*["'\'']\([^"'\'']*\).*/\1/p' "$f" 2>/dev/null | head -n 1)
case "$s" in
"~/"*) s="$HOME/${s#??}" ;;
esac
[ -n "$s" ] && { SSH_AUTH_SOCK="$s" ssh-add -l >/dev/null 2>&1; echo "answers $?"; }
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
		case len(f) >= 3 && f[0] == "version" && f[1] == "sshush":
			d.Version = f[2]
		case len(f) == 2 && f[0] == "answers":
			d.Answers = f[1] == "0" || f[1] == "1" // 1 is an agent with no keys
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
	said, err := e.sys.Output(ctx, "", "wsl.exe", "--list", "--running", "--quiet")
	if err != nil {
		return skip("no distro is running")
	}
	var names []string
	for _, line := range strings.Split(said, "\n") {
		if n := strings.TrimSpace(line); IsUserDistro(n) {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return skip("no distro is running")
	}
	status := OK
	var lines []string
	setUp := false
	for _, d := range Distros(ctx, e.sys, names) {
		if d.Type == config.AgentTypeWindows && (!d.Ready() || d.Version != version.Version) {
			status = Warn
		}
		setUp = setUp || (d.Type == config.AgentTypeWindows && !d.Answers)
		lines = append(lines, d.Name+": "+d.State())
	}
	r := Result{Status: status, Detail: strings.Join(lines, "; ")}
	if setUp {
		r.Detail += ". 'sshush start' in the distro starts its relay"
	}
	return r
}
