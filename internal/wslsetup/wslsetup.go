// Package wslsetup has WSL distros use the agent on Windows, from Windows. A
// distro with no sshush of its own is given sshush-wsl-relay, a small program
// that comes with sshush on Windows, and a few lines in the startup file of
// the user's shell that start it. Nothing outside the user's home directory in
// the distro is touched, and what a startup file becomes is worked out first,
// so that the user can be shown it.
package wslsetup

import (
	"bytes"
	"compress/gzip"
	"context"
	"debug/elf"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ollykeran/sshush/internal/doctor"
)

const (
	beginMark = "# >>> sshush wsl relay >>>"
	endMark   = "# <<< sshush wsl relay <<<"
	unitName  = "sshush-wsl-relay.service"
)

// Machine is what there is to know about a distro before setting it up.
type Machine struct {
	Arch    string // as uname -m has it
	Home    string
	Shell   string // the base name of the user's shell
	Systemd bool   // the user's systemd runs
	// HasUnit is true when the relay's systemd user unit is there, from an
	// earlier 'sshush wsl setup --systemd'.
	HasUnit bool
	// RC is the startup file the shell reads, and Old what is in it.
	RC  string
	Old []byte
	// Windows is sshush.exe as the distro sees it.
	Windows string
}

// Change is what setting a distro up, or undoing that, comes to.
type Change struct {
	Distro string
	Machine
	// New is what the startup file becomes.
	New []byte
	// Unit is the systemd user unit to write, "" for none.
	Unit string

	binary []byte
}

// quote makes s one word of a POSIX shell.
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// quoteFish makes s one word of fish.
func quoteFish(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, "'", `\'`).Replace(s) + "'"
}

// lookScript finds out what Machine holds. Like doctor's scripts it is read
// from stdin, as wsl.exe would rewrite parts of it in an argument. %s is
// sshush.exe, as Windows has it.
const lookScript = `echo "arch $(uname -m)"
echo "home $HOME"
sh=$(getent passwd "$(id -u)" 2>/dev/null | cut -d: -f7)
sh=$(basename "${sh:-${SHELL:-sh}}")
echo "shell $sh"
systemctl --user show-environment >/dev/null 2>&1 && echo "systemd yes"
[ -e "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/` + unitName + `" ] && echo "unit yes"
case "$sh" in
bash) rc="$HOME/.bashrc" ;;
zsh) rc="${ZDOTDIR:-$HOME}/.zshrc" ;;
fish) rc="${XDG_CONFIG_HOME:-$HOME/.config}/fish/conf.d/sshush-wsl-relay.fish" ;;
*) rc="$HOME/.profile" ;;
esac
echo "rc $rc"
[ -e "$rc" ] && echo "old $(base64 <"$rc" | tr -d '\n')"
echo "windows $(wslpath -a -u %s)"
exit 0
`

// look asks the distro what it is like.
func look(ctx context.Context, sys doctor.System, distro, windowsExe string) (Machine, error) {
	said, err := runScript(ctx, sys, distro, fmt.Sprintf(lookScript, quote(windowsExe)))
	if err != nil {
		return Machine{}, err
	}
	m, err := parseLook(said)
	if err != nil {
		return Machine{}, fmt.Errorf("%s: %w", distro, err)
	}
	return m, nil
}

func parseLook(said string) (Machine, error) {
	var m Machine
	for _, line := range strings.Split(strings.ReplaceAll(said, "\r\n", "\n"), "\n") {
		key, value, _ := strings.Cut(line, " ")
		switch key {
		case "arch":
			m.Arch = value
		case "home":
			m.Home = value
		case "shell":
			m.Shell = value
		case "systemd":
			m.Systemd = true
		case "unit":
			m.HasUnit = true
		case "rc":
			m.RC = value
		case "old":
			old, err := base64.StdEncoding.DecodeString(value)
			if err != nil {
				return Machine{}, fmt.Errorf("its startup file could not be read: %w", err)
			}
			m.Old = old
		case "windows":
			m.Windows = value
		}
	}
	switch {
	case !path.IsAbs(m.Home) || !path.IsAbs(m.RC):
		return Machine{}, errors.New("it did not say where its home directory is")
	case !path.IsAbs(m.Windows):
		return Machine{}, errors.New("it cannot see sshush.exe: are Windows drives mounted in it?")
	}
	return m, nil
}

// runScript runs a script in the distro as its default user.
func runScript(ctx context.Context, sys doctor.System, distro, script string) (string, error) {
	said, err := sys.Output(ctx, script, "wsl.exe", "-d", distro, "--", "sh", "-s")
	if err != nil {
		if words := strings.Join(strings.Fields(said), " "); words != "" {
			return "", fmt.Errorf("%s: %s", distro, words)
		}
		return "", fmt.Errorf("%s: %w", distro, err)
	}
	return said, nil
}

// snippet is the lines for the startup file.
func (m Machine) snippet() string {
	if m.Shell == "fish" {
		flags := "--windows-sshush " + quoteFish(m.Windows)
		return beginMark + `
# Added by 'sshush wsl setup' on Windows; 'sshush wsl remove' takes it out.
if test -x "$HOME/.local/bin/sshush-wsl-relay"
    "$HOME/.local/bin/sshush-wsl-relay" start --shell fish ` + flags + ` | source
    if not command -q sshush
        function sshush
            "$HOME/.local/bin/sshush-wsl-relay" run ` + flags + ` -- $argv
        end
    end
end
` + endMark + "\n"
	}
	flags := "--windows-sshush " + quote(m.Windows)
	return beginMark + `
# Added by 'sshush wsl setup' on Windows; 'sshush wsl remove' takes it out.
if [ -x "$HOME/.local/bin/sshush-wsl-relay" ]; then
    eval "$("$HOME/.local/bin/sshush-wsl-relay" start ` + flags + `)"
    command -v sshush >/dev/null 2>&1 || sshush() {
        "$HOME/.local/bin/sshush-wsl-relay" run ` + flags + ` -- "$@"
    }
fi
` + endMark + "\n"
}

// unit is the systemd user unit, in which a % has to be doubled and what is
// between quotes escaped.
func (m Machine) unit() string {
	q := `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$").Replace(m.Windows) + `"`
	return `# Added by 'sshush wsl setup --systemd' on Windows.
[Unit]
Description=Use the sshush agent on Windows

[Service]
ExecStart=%h/.local/bin/sshush-wsl-relay serve --windows-sshush ` + q + `

[Install]
WantedBy=default.target
`
}

// withoutSnippet is text with the snippet taken out. A snippet with no end is
// an error: what is the user's cannot be told from what is not.
func withoutSnippet(text string) (string, error) {
	for {
		i := strings.Index(text, beginMark)
		if i < 0 {
			return text, nil
		}
		n := strings.Index(text[i:], endMark)
		if n < 0 {
			return "", fmt.Errorf("the line %q has no %q after it; take the lines out by hand", beginMark, endMark)
		}
		end := i + n + len(endMark)
		if strings.HasPrefix(text[end:], "\n") {
			end++
		}
		// The blank line that was put before it goes as well.
		if strings.HasSuffix(text[:i], "\n\n") {
			i--
		}
		text = text[:i] + text[end:]
	}
}

// withSnippet is text with the snippet in it, where one was before or at the
// end.
func withSnippet(text, snippet string) (string, error) {
	if i := strings.Index(text, beginMark); i >= 0 {
		n := strings.Index(text[i:], endMark)
		if n < 0 {
			_, err := withoutSnippet(text)
			return "", err
		}
		end := i + n + len(endMark)
		if strings.HasPrefix(text[end:], "\n") {
			end++
		}
		return text[:i] + snippet + text[end:], nil
	}
	switch {
	case text == "":
	case strings.HasSuffix(text, "\n"):
		text += "\n"
	default:
		text += "\n\n"
	}
	return text + snippet, nil
}

// Options are the user's choices in setting a distro up.
type Options struct {
	// Systemd also writes a user unit, so that the relay runs before a shell
	// has.
	Systemd bool
}

// ErrNoRelay is the error of a distro that is not set up with the relay.
var ErrNoRelay = errors.New("it was not set up by 'sshush wsl setup'")

// Plan works out what giving the distro the relay comes to. It changes
// nothing.
func Plan(ctx context.Context, sys doctor.System, distro string, o Options) (Change, error) {
	exe, dir, err := windowsExe(sys)
	if err != nil {
		return Change{}, err
	}
	m, err := look(ctx, sys, distro, exe)
	if err != nil {
		return Change{}, err
	}
	if o.Systemd && !m.Systemd {
		return Change{}, fmt.Errorf("%s: systemd does not run there", distro)
	}
	// Setting up again, as an update does, keeps the unit there is.
	o.Systemd = o.Systemd || (m.HasUnit && m.Systemd)
	c, err := m.plan(o)
	if err != nil {
		return Change{}, fmt.Errorf("%s: %s: %w", distro, m.RC, err)
	}
	c.Distro = distro
	if c.binary, err = relayBinary(dir, m.Arch); err != nil {
		return Change{}, err
	}
	return c, nil
}

func (m Machine) plan(o Options) (Change, error) {
	text, err := withSnippet(string(m.Old), m.snippet())
	if err != nil {
		return Change{}, err
	}
	c := Change{Machine: m, New: []byte(text)}
	if o.Systemd {
		c.Unit = m.unit()
	}
	return c, nil
}

// windowsExe is sshush.exe, as WSL is to run it, and the directory this
// program is in. A Store package's own directory is another for each version,
// so for that it is the alias.
func windowsExe(sys doctor.System) (exe, dir string, err error) {
	self, err := os.Executable()
	if err != nil {
		return "", "", err
	}
	dir = filepath.Dir(self)
	exe = filepath.Join(dir, "sshush.exe")
	if strings.Contains(strings.ToLower(dir), `\windowsapps\`) {
		exe = filepath.Join(sys.Getenv("LOCALAPPDATA"), "Microsoft", "WindowsApps", "sshush.exe")
	}
	if !sys.Exists(exe) {
		return "", "", fmt.Errorf("cannot find %s", exe)
	}
	return exe, dir, nil
}

var relayArch = map[string]struct {
	name    string
	machine elf.Machine
}{
	"x86_64":  {"amd64", elf.EM_X86_64},
	"aarch64": {"arm64", elf.EM_AARCH64},
}

// relayBinary reads the relay for the machine uname calls arch, which comes
// beside sshush.exe.
func relayBinary(dir, arch string) ([]byte, error) {
	a, ok := relayArch[arch]
	if !ok {
		return nil, fmt.Errorf("there is no sshush-wsl-relay for %s", arch)
	}
	p := filepath.Join(dir, "sshush-wsl-relay-linux-"+a.name)
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("the relay that comes with sshush is missing: %w", err)
	}
	f, err := elf.NewFile(bytes.NewReader(b))
	if err != nil || f.Machine != a.machine {
		return nil, fmt.Errorf("%s is not a program for %s", p, arch)
	}
	return b, nil
}

// applyScript writes what a Change says. The startup file must still be what
// the user was shown the change of, and is written in place, as it can be a
// link to one kept elsewhere.
const applyScript = `set -e
exec 2>&1
rc=@RC@
old=
[ -e "$rc" ] && old=$(base64 <"$rc" | tr -d '\n')
if [ "$old" != "@OLD@" ]; then echo "$rc has changed meanwhile; try again"; exit 1; fi
umask 077
bin="$HOME/.local/bin"
mkdir -p "$bin" "$(dirname "$rc")"
t=$(mktemp "$bin/.sshush-wsl-relay.XXXXXX")
n=$(mktemp "$bin/.sshush-wsl-rc.XXXXXX")
trap 'rm -f "$t" "$n"' EXIT
base64 -d <<'SSHUSH_EOF' | gzip -dc >"$t"
@BINARY@
SSHUSH_EOF
chmod 755 "$t"
"$t" version >/dev/null
base64 -d >"$n" <<'SSHUSH_EOF'
@NEW@
SSHUSH_EOF
mv -f "$t" "$bin/sshush-wsl-relay"
cat "$n" >"$rc"
systemctl --user stop ` + unitName + ` >/dev/null 2>&1 || true
"$bin/sshush-wsl-relay" stop
@UNIT@
"$bin/sshush-wsl-relay" start --windows-sshush @WINDOWS@ >/dev/null </dev/null
`

const unitScript = `u="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
mkdir -p "$u"
base64 -d >"$u/` + unitName + `" <<'SSHUSH_EOF'
@UNITTEXT@
SSHUSH_EOF
systemctl --user daemon-reload
systemctl --user enable --now ` + unitName

// wrap is b in base64, in lines of a length any shell takes.
func wrap(b []byte) string {
	s := base64.StdEncoding.EncodeToString(b)
	var out strings.Builder
	for len(s) > 76 {
		out.WriteString(s[:76] + "\n")
		s = s[76:]
	}
	out.WriteString(s)
	return out.String()
}

func (c Change) script() (string, error) {
	var z bytes.Buffer
	w, err := gzip.NewWriterLevel(&z, gzip.BestCompression)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(c.binary); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	unit := ""
	if c.Unit != "" {
		unit = strings.ReplaceAll(unitScript, "@UNITTEXT@", wrap([]byte(c.Unit)))
	}
	return strings.NewReplacer(
		"@RC@", quote(c.RC),
		"@OLD@", base64.StdEncoding.EncodeToString(c.Old),
		"@BINARY@", wrap(z.Bytes()),
		"@NEW@", wrap(c.New),
		"@UNIT@", unit,
		"@WINDOWS@", quote(c.Windows),
	).Replace(applyScript), nil
}

// Apply makes the change.
func (c Change) Apply(ctx context.Context, sys doctor.System) error {
	script, err := c.script()
	if err != nil {
		return err
	}
	_, err = runScript(ctx, sys, c.Distro, script)
	return err
}

// PlanRemoval works out what taking the relay out of the distro comes to.
func PlanRemoval(ctx context.Context, sys doctor.System, distro string) (Change, error) {
	// Only the startup file matters, so any path does for sshush.exe.
	m, err := look(ctx, sys, distro, `C:\`)
	if err != nil {
		return Change{}, err
	}
	text, err := withoutSnippet(string(m.Old))
	if err != nil {
		return Change{}, fmt.Errorf("%s: %s: %w", distro, m.RC, err)
	}
	return Change{Distro: distro, Machine: m, New: []byte(text)}, nil
}

const removeScript = `set -e
exec 2>&1
rc=@RC@
bin="$HOME/.local/bin/sshush-wsl-relay"
old=
[ -e "$rc" ] && old=$(base64 <"$rc" | tr -d '\n')
if [ "$old" != "@OLD@" ]; then echo "$rc has changed meanwhile; try again"; exit 1; fi
if [ "$old" != "@NEW64@" ]; then
n=$(umask 077; mktemp "$HOME/.sshush-wsl-rc.XXXXXX")
trap 'rm -f "$n"' EXIT
base64 -d >"$n" <<'SSHUSH_EOF'
@NEW@
SSHUSH_EOF
@WRITE@
fi
u="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/` + unitName + `"
if [ -e "$u" ]; then
systemctl --user disable --now ` + unitName + ` >/dev/null 2>&1 || true
rm -f "$u"
systemctl --user daemon-reload >/dev/null 2>&1 || true
fi
if [ -x "$bin" ]; then "$bin" stop || true; fi
rm -f "$bin" "$HOME/.ssh/sshush-windows.sock.log" "$HOME/.ssh/sshush-windows.sock.lock"
`

// Remove makes the change PlanRemoval worked out, and takes the relay out.
func (c Change) Remove(ctx context.Context, sys doctor.System) error {
	write := `cat "$n" >"$rc"`
	// fish's file was this package's own, so nothing is left of it.
	if c.Shell == "fish" && len(bytes.TrimSpace(c.New)) == 0 {
		write = `rm -f "$rc"`
	}
	_, err := runScript(ctx, sys, c.Distro, strings.NewReplacer(
		"@RC@", quote(c.RC),
		"@OLD@", base64.StdEncoding.EncodeToString(c.Old),
		"@NEW64@", base64.StdEncoding.EncodeToString(c.New),
		"@NEW@", wrap(c.New),
		"@WRITE@", write,
	).Replace(removeScript))
	return err
}

// Diff is what becomes of the startup file, for the user to read: the lines
// that go and come, with a few around them. There is one place that changes.
func (c Change) Diff() string {
	if bytes.Equal(c.Old, c.New) {
		return ""
	}
	a, b := lines(string(c.Old)), lines(string(c.New))
	head := 0
	for head < len(a) && head < len(b) && a[head] == b[head] {
		head++
	}
	tail := 0
	for tail < len(a)-head && tail < len(b)-head && a[len(a)-1-tail] == b[len(b)-1-tail] {
		tail++
	}
	const context = 2
	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", c.RC, c.RC)
	write := func(mark string, ls []string) {
		for _, l := range ls {
			out.WriteString(mark + l + "\n")
		}
	}
	write(" ", a[max(head-context, 0):head])
	write("-", a[head:len(a)-tail])
	write("+", b[head:len(b)-tail])
	write(" ", a[len(a)-tail:min(len(a)-tail+context, len(a))])
	return out.String()
}

func lines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

var distroName = regexp.MustCompile(`^[\pL\pN][\pL\pN ._-]*$`)

// List is the distros that are installed, less the machinery of Docker
// Desktop and Podman.
func List(ctx context.Context, sys doctor.System) ([]string, error) {
	if _, err := sys.LookPath("wsl.exe"); err != nil {
		return nil, errors.New("WSL is not installed")
	}
	said, err := sys.Output(ctx, "", "wsl.exe", "--list", "--quiet")
	if err != nil {
		return nil, errors.New("WSL has no distros")
	}
	var out []string
	for _, line := range strings.Split(said, "\n") {
		if n := strings.TrimSpace(line); doctor.IsUserDistro(n) && distroName.MatchString(n) {
			out = append(out, n)
		}
	}
	return out, nil
}
