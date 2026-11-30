package tui

import (
	"errors"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/hygiene"
)

// A key's details on the Vault tab: what is kept of the selected one under the
// table, and the prompt that changes it.

// metaField is one of the details that can be changed.
type metaField int

const (
	metaTags metaField = iota
	metaNotes
	metaExpires
)

var metaTitles = map[metaField]string{
	metaTags:    "Tags, with spaces between them",
	metaNotes:   "Notes (kept unencrypted: no secrets)",
	metaExpires: "Date to be reminded to replace the key on, such as 2027-06-30 (empty for none)",
}

// selectedRow is the row the table's cursor is on, or nil.
func (s *VaultScreen) selectedRow() *vaultIdentityRow {
	fp := s.selectedFingerprint()
	for i := range s.rows {
		if s.rows[i].fingerprint == fp {
			return &s.rows[i]
		}
	}
	return nil
}

// startMeta opens the prompt for one of the selected key's details.
func (s *VaultScreen) startMeta(f metaField) tea.Cmd {
	row := s.selectedRow()
	if row == nil {
		return nil
	}
	s.showMeta, s.metaField, s.metaKey = true, f, row.fingerprint
	switch f {
	case metaTags:
		s.metaInput.SetValue(strings.Join(row.meta.Tags, " "))
	case metaNotes:
		s.metaInput.SetValue(strings.Join(strings.Fields(row.meta.Notes), " "))
	case metaExpires:
		s.metaInput.SetValue(row.meta.ExpiresOn)
	}
	s.metaInput.CursorEnd()
	return s.metaInput.Focus()
}

func (s *VaultScreen) handleMetaInput(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		s.showMeta = false
		s.metaInput.Blur()
		return s, nil
	case "enter":
		e := metaEdit(s.metaField, s.metaInput.Value())
		if err := e.Check(); err != nil {
			s.status, s.statusErr = err.Error(), true
			return s, nil
		}
		s.showMeta = false
		s.metaInput.Blur()
		return s, editVaultMetaCmd(s.socketPath, s.metaKey, e)
	}
	var cmd tea.Cmd
	s.metaInput, cmd = s.metaInput.Update(msg)
	return s, cmd
}

// metaEdit is the change that typing text for f asks for.
func metaEdit(f metaField, text string) agent.KeyMetaEdit {
	text = strings.TrimSpace(text)
	switch f {
	case metaTags:
		tags := strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' })
		if tags == nil {
			tags = []string{}
		}
		return agent.KeyMetaEdit{Tags: &tags}
	case metaNotes:
		return agent.KeyMetaEdit{Notes: &text}
	}
	return agent.KeyMetaEdit{ExpiresOn: &text}
}

// toggleNotify marks the selected key to notify of, or takes the mark off.
func (s *VaultScreen) toggleNotify() tea.Cmd {
	row := s.selectedRow()
	if row == nil {
		return nil
	}
	on := !row.meta.Notify
	return editVaultMetaCmd(s.socketPath, row.fingerprint, agent.KeyMetaEdit{Notify: &on})
}

// metaLine is the selected key's details on one line, at most width wide.
func (s *VaultScreen) metaLine(width int) string {
	row := s.selectedRow()
	if row == nil {
		return ""
	}
	var parts []string
	for _, l := range hygiene.MetaLines(row.meta, time.Now()) {
		parts = append(parts, audit.Clean(l))
	}
	return ansi.Truncate(strings.Join(parts, " · "), max(width-2, 1), "…")
}

func (s *VaultScreen) metaView(width, height int, st Styles) tea.View {
	title := st.SectionTitleStyle.Render(metaTitles[s.metaField])
	body := title + "\n" + st.FocusedBorderStyle.Render(s.metaInput.View())
	return tea.NewView(lipgloss.Place(width, height, lipgloss.Center, lipgloss.Center, body))
}

func editVaultMetaCmd(socketPath, fp string, e agent.KeyMetaEdit) tea.Cmd {
	return func() tea.Msg {
		sess, err := agent.Open(socketPath)
		if err != nil {
			return vaultOpResultMsg{err: errors.New("the agent is not running")}
		}
		defer sess.Close()
		err = sess.EditKeyMeta(fp, e)
		switch {
		case errors.Is(err, agent.ErrVaultLocked):
			err = errors.New("vault locked - press U to unlock")
		case errors.Is(err, agent.ErrOpUnknown), errors.Is(err, agent.ErrOpUnsupported):
			err = errors.New("this agent keeps no details of its keys; restart it with 'sshush reload'")
		}
		return vaultOpResultMsg{status: "key details changed", err: err}
	}
}
