package tui

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/ollykeran/sshush/internal/copyid"
	"github.com/ollykeran/sshush/internal/knownhosts"
)

// keyAction is something that can be done with a key elsewhere. The sshush
// command that does it is run with the terminal to itself: it may ask anything.
type keyAction struct {
	label string
	// ask is what must be typed first, or "" when nothing must.
	ask string
	// args are the command's arguments for the key fp, given what was typed.
	args func(fp, typed string) ([]string, error)
}

var keyActions = []keyAction{
	{"Deploy to server", "user@host, or user@host:port", func(fp, typed string) ([]string, error) {
		if _, err := copyid.ParseTarget(typed); err != nil {
			return nil, err
		}
		return []string{"copy-id", "-i", fp, "--", typed}, nil
	}},
	{"Add to GitHub, to sign in with", "", func(fp, _ string) ([]string, error) { return []string{"github", "add-key", fp}, nil }},
	{"Add to GitHub, to verify commits with", "", func(fp, _ string) ([]string, error) {
		return []string{"github", "add-key", fp, "--signing"}, nil
	}},
	{"Add to GitLab", "", func(fp, _ string) ([]string, error) { return []string{"gitlab", "add-key", fp}, nil }},
	{"Use for git signing", "", func(fp, _ string) ([]string, error) { return []string{"git", "signing", "setup", "--key", fp}, nil }},
	{"Hosts it is offered to", "hosts, with spaces between them; none for every host", func(fp, typed string) ([]string, error) {
		hosts := strings.FieldsFunc(typed, func(r rune) bool { return r == ',' || r <= ' ' })
		if len(hosts) == 0 {
			return []string{"hosts", fp, "--all"}, nil
		}
		return append([]string{"hosts", fp}, hosts...), knownhosts.CheckPatterns(hosts)
	}},
	{"Write hosts into ssh config", "", func(string, string) ([]string, error) { return []string{"ssh-config", "sync"}, nil }},
	{"Add a host to ssh config", "a name for it, and user@host or host", func(fp, typed string) ([]string, error) {
		f := strings.Fields(typed)
		if len(f) != 2 || strings.HasPrefix(f[0], "-") {
			return nil, fmt.Errorf("type a name, and then user@host")
		}
		t, err := copyid.ParseTarget(f[1])
		if err != nil {
			return nil, err
		}
		args := []string{"ssh-config", "add", f[0], "--host", t.Host, "--key", fp}
		if t.User != "" {
			args = append(args, "--user", t.User)
		}
		if t.Port != 0 {
			args = append(args, "--port", fmt.Sprint(t.Port))
		}
		return args, nil
	}},
	{"Known hosts", "", func(string, string) ([]string, error) { return []string{"known-hosts", "list"}, nil }},
	{"Remove a known host", "the host, as ssh is told it", func(_, typed string) ([]string, error) {
		if _, err := copyid.ParseTarget(typed); err != nil {
			return nil, err
		}
		return []string{"known-hosts", "remove", "--", typed}, nil
	}},
}

// keyMenu is the popup of what can be done with a loaded key.
type keyMenu struct {
	active      bool
	fp, comment string
	selected    int
	typing      bool
	in          textinput.Model
	err         string
}

func newKeyMenu() keyMenu {
	ti := textinput.New()
	ti.Prompt = ""
	return keyMenu{in: ti}
}

func (m *keyMenu) show(fp, comment string) {
	m.active, m.fp, m.comment, m.selected, m.typing, m.err = true, fp, comment, 0, false, ""
}

// keyCommandDoneMsg is sent when a key action's command has ended.
type keyCommandDoneMsg struct{ err error }

// runKeyCommand runs sshush with args and the terminal to itself; tests replace
// it.
var runKeyCommand = func(configPath string, args []string) tea.Cmd {
	self, err := os.Executable()
	if err != nil {
		return func() tea.Msg { return keyCommandDoneMsg{err} }
	}
	// Before the arguments: what follows a -- is no flag.
	if configPath != "" {
		args = append([]string{"--config", configPath}, args...)
	}
	return tea.Exec(&pausingCommand{Cmd: exec.Command(self, args...)}, func(err error) tea.Msg { return keyCommandDoneMsg{err} })
}

// pausingCommand waits for Enter once its command has ended: what it said would
// be gone with the next screen.
type pausingCommand struct{ *exec.Cmd }

func (c *pausingCommand) SetStdin(r io.Reader)  { c.Stdin = r }
func (c *pausingCommand) SetStdout(w io.Writer) { c.Stdout = w }
func (c *pausingCommand) SetStderr(w io.Writer) { c.Stderr = w }

func (c *pausingCommand) Run() error {
	err := c.Cmd.Run()
	fmt.Fprint(c.Stdout, "\nPress Enter to go back. ")
	b := make([]byte, 1)
	for {
		if n, rerr := c.Stdin.Read(b); rerr != nil || n == 1 && b[0] == '\n' {
			return err
		}
	}
}

// update handles a key while the menu is open.
func (m *keyMenu) update(msg tea.KeyPressMsg, configPath string) tea.Cmd {
	a := keyActions[m.selected]
	if m.typing {
		switch msg.String() {
		case "esc":
			m.typing = false
			m.in.Blur()
			return nil
		case "enter":
			return m.run(a, strings.TrimSpace(m.in.Value()), configPath)
		}
		var cmd tea.Cmd
		m.in, cmd = m.in.Update(msg)
		return cmd
	}
	switch msg.String() {
	case "esc", "q", "m":
		m.active = false
	case "up", "k":
		m.selected = max(m.selected-1, 0)
	case "down", "j":
		m.selected = min(m.selected+1, len(keyActions)-1)
	case "enter":
		if a.ask == "" {
			return m.run(a, "", configPath)
		}
		m.typing, m.err = true, ""
		m.in.SetValue("")
		return m.in.Focus()
	}
	return nil
}

func (m *keyMenu) run(a keyAction, typed, configPath string) tea.Cmd {
	args, err := a.args(m.fp, typed)
	if err != nil {
		m.err = err.Error()
		return nil
	}
	m.active, m.typing = false, false
	m.in.Blur()
	return runKeyCommand(configPath, args)
}

func (m *keyMenu) view(st Styles, width int) string {
	name := m.comment
	if name == "" {
		name = m.fp
	}
	if m.typing {
		a := keyActions[m.selected]
		out := []string{st.SectionTitleStyle.Render(" " + a.label + " - " + name), st.SectionBox(a.ask, m.in.View(), width, true)}
		if m.err != "" {
			out = append(out, st.ErrorStyle.Render("  "+m.err))
		}
		return lipgloss.JoinVertical(lipgloss.Left, out...)
	}
	var rows []string
	for i, a := range keyActions {
		if i == m.selected {
			rows = append(rows, st.FocusStyle.Render("> "+a.label))
		} else {
			rows = append(rows, "  "+a.label)
		}
	}
	return lipgloss.JoinVertical(lipgloss.Left, st.SectionTitleStyle.Render(" "+name),
		st.SectionBox("Key", strings.Join(rows, "\n"), width, true))
}
