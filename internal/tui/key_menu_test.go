package tui

import (
	"bytes"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestKeyMenu(t *testing.T) {
	old := runKeyCommand
	t.Cleanup(func() { runKeyCommand = old })
	var ran []string
	runKeyCommand = func(_ string, args []string) tea.Cmd { ran = args; return nil }
	press := func(a *AgentScreen, keys ...tea.KeyPressMsg) *AgentScreen {
		for _, k := range keys {
			m, _ := a.Update(k)
			a = m.(*AgentScreen)
		}
		return a
	}
	down, enter, esc := tea.KeyPressMsg{Code: tea.KeyDown}, tea.KeyPressMsg{Code: tea.KeyEnter}, tea.KeyPressMsg{Code: tea.KeyEscape}
	menu := tea.KeyPressMsg{Code: 'm', Text: "m"}

	_, a := newAgentTestSkeleton()
	a.width, a.height = 100, 40
	a.focus = agentFocusTable
	if a = press(a, menu); a.keyMenu.active {
		t.Fatal("opened for no key")
	}
	seedAgentKeyRows(a, 2)
	fp := a.keyTable.SelectedRow()[1]
	if a = press(a, menu); !a.keyMenu.active || !a.HasModal() || !strings.Contains(a.View().Content, "Deploy to server") {
		t.Fatalf("the menu did not open:\n%s", a.View().Content)
	}
	// What must be typed is checked before anything runs.
	a = press(a, enter)
	a.keyMenu.in.SetValue("-oProxyCommand=x")
	if a = press(a, enter); ran != nil || a.keyMenu.err == "" || !a.keyMenu.active {
		t.Errorf("ran %q", ran)
	}
	a.keyMenu.in.SetValue("me@host")
	if a = press(a, enter); !slices.Equal(ran, []string{"copy-id", "-i", fp, "--", "me@host"}) || a.keyMenu.active {
		t.Errorf("ran %q", ran)
	}
	if a = press(a, menu, down, enter); !slices.Equal(ran, []string{"github", "add-key", fp}) {
		t.Errorf("ran %q", ran)
	}
	if a = press(a, menu, enter, esc); a.keyMenu.typing || !a.keyMenu.active {
		t.Error("esc did not go back to the menu")
	}
	if a = press(a, esc); a.HasModal() {
		t.Error("esc did not close the menu")
	}
	m, _ := a.Update(keyCommandDoneMsg{errors.New("exit status 1")})
	if a = m.(*AgentScreen); !a.statusErr {
		t.Error("says nothing of what did not work")
	}
}

func TestKeyActions(t *testing.T) {
	for _, tc := range []struct {
		label, typed string
		want         []string
	}{
		{"Hosts it is offered to", "", []string{"hosts", "FP", "--all"}},
		{"Hosts it is offered to", "a, *.b", []string{"hosts", "FP", "a", "*.b"}},
		{"Hosts it is offered to", "--all", nil},
		{"Add a host to ssh config", "web me@h:22", []string{"ssh-config", "add", "web", "--host", "h", "--key", "FP", "--user", "me", "--port", "22"}},
		{"Add a host to ssh config", "--yes h", nil},
		{"Add a host to ssh config", "web", nil},
		{"Remove a known host", "h", []string{"known-hosts", "remove", "--", "h"}},
		{"Use for git signing", "", []string{"git", "signing", "setup", "--key", "FP"}},
	} {
		i := slices.IndexFunc(keyActions, func(a keyAction) bool { return a.label == tc.label })
		got, err := keyActions[i].args("FP", tc.typed)
		if tc.want == nil {
			if err == nil {
				t.Errorf("%s: took %q", tc.label, tc.typed)
			}
		} else if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, %v, want %q", tc.label, got, err, tc.want)
		}
	}
}

func TestPausingCommand(t *testing.T) {
	var out bytes.Buffer
	c := &pausingCommand{exec.Command("go", "version")}
	c.SetStdout(&out)
	c.SetStdin(strings.NewReader("x\n"))
	if err := c.Run(); err != nil || !strings.Contains(out.String(), "go version") || !strings.Contains(out.String(), "Press Enter") {
		t.Errorf("%v, said %q", err, out.String())
	}
}
