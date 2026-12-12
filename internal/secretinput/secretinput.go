// Package secretinput is a masked text input for Bubble Tea that keeps what
// is typed in secure memory.
//
// bubbles' textinput keeps its value as a slice of runes, hands it out as a
// string, and draws it into the view (masked, but from the value), so a
// passphrase typed into it is copied onto the heap again and again and never
// cleared. This input keeps the bytes typed in one buffer from
// [securemem.New], grown by moving them to a bigger one, and draws only the
// echo character, so nothing secret reaches the view.
//
// What it cannot help: the terminal's input reaches Bubble Tea, and so this
// input, a key at a time as strings of its own (a paste, all at once), and
// those are left to the garbage collector.
package secretinput

import (
	"strings"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/ollykeran/sshush/internal/securemem"
)

// StyleState is how the input looks focused or blurred.
type StyleState struct {
	Prompt, Text, Placeholder lipgloss.Style
}

// Styles is how the input looks.
type Styles struct {
	Focused, Blurred StyleState
	Cursor           lipgloss.Style // drawn on a space after what is typed
}

// Model is the input. Copies of a Model share what is typed: there is one
// buffer, whichever copy Update returned.
type Model struct {
	Prompt      string
	Placeholder string
	EchoChar    rune // drawn once for each character typed
	Width       int  // at most this many echo characters are drawn; 0 for no limit
	Styles      Styles

	s *state
}

type state struct {
	buf     []byte // from securemem.New; buf[:n] is what is typed
	n       int
	focused bool
}

// New returns an empty, blurred input that echoes '•'.
func New() Model {
	return Model{Prompt: "> ", EchoChar: '•', Styles: Styles{Cursor: lipgloss.NewStyle().Reverse(true)}, s: &state{}}
}

// Focus focuses the input, so it takes keys.
func (m Model) Focus() tea.Cmd {
	m.s.focused = true
	return nil
}

// Blur stops the input taking keys.
func (m Model) Blur() { m.s.focused = false }

// Focused is whether the input takes keys.
func (m Model) Focused() bool { return m.s.focused }

// Len is how many bytes are typed.
func (m Model) Len() int { return m.s.n }

// Reset clears what is typed.
func (m Model) Reset() {
	securemem.Free(m.s.buf)
	m.s.buf, m.s.n = nil, 0
}

// Take returns what is typed, in memory from securemem.New for the caller to
// securemem.Free, and clears the input. Nothing typed is nil.
func (m Model) Take() []byte {
	if m.s.n == 0 {
		return nil
	}
	out := securemem.New(m.s.n)
	copy(out, m.s.buf[:m.s.n])
	m.Reset()
	return out
}

// Equal is whether what is typed is b.
func (m Model) Equal(b []byte) bool {
	return m.s.n == len(b) && string(m.s.buf[:m.s.n]) == string(b) // compared, not copied
}

// Update takes a key, or a paste, while the input is focused.
func (m Model) Update(msg tea.Msg) (Model, tea.Cmd) {
	if !m.s.focused {
		return m, nil
	}
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		switch msg.String() {
		case "backspace", "ctrl+h":
			_, size := utf8.DecodeLastRune(m.s.buf[:m.s.n])
			m.s.n -= size
			clear(m.s.buf[m.s.n:])
		case "ctrl+u":
			m.Reset()
		default:
			if msg.Text != "" && msg.Mod&^tea.ModShift == 0 {
				m.insert(msg.Text)
			}
		}
	case tea.PasteMsg:
		m.insert(strings.NewReplacer("\r", "", "\n", "").Replace(msg.Content))
	}
	return m, nil
}

// insert adds text after what is typed.
func (m Model) insert(text string) {
	if m.s.n+len(text) > len(m.s.buf) {
		bigger := securemem.New(max(64, 2*(m.s.n+len(text))))
		copy(bigger, m.s.buf[:m.s.n])
		securemem.Free(m.s.buf)
		m.s.buf = bigger
	}
	m.s.n += copy(m.s.buf[m.s.n:], text)
}

// View draws the prompt and an echo character for each character typed, or
// the placeholder when nothing is.
func (m Model) View() string {
	st := m.Styles.Blurred
	if m.s.focused {
		st = m.Styles.Focused
	}
	var b strings.Builder
	b.WriteString(st.Prompt.Render(m.Prompt))
	count := utf8.RuneCount(m.s.buf[:m.s.n])
	if m.Width > 0 {
		count = min(count, m.Width)
	}
	cursor := ""
	if m.s.focused {
		cursor = m.Styles.Cursor.Render(" ")
	}
	if count == 0 && m.Placeholder != "" {
		b.WriteString(cursor + st.Placeholder.Render(m.Placeholder))
		return b.String()
	}
	b.WriteString(st.Text.Render(strings.Repeat(string(m.EchoChar), count)))
	b.WriteString(cursor)
	return b.String()
}
