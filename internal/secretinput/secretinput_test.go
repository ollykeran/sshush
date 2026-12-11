package secretinput

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/ollykeran/sshush/internal/securemem"
)

func typed(m Model, keys ...tea.Msg) Model {
	for _, k := range keys {
		m, _ = m.Update(k)
	}
	return m
}

func text(s string) tea.Msg { return tea.KeyPressMsg{Text: s, Code: []rune(s)[0]} }

var backspace = tea.KeyPressMsg{Code: tea.KeyBackspace}

func TestTypingAndTaking(t *testing.T) {
	m := New()
	m.Focus()
	m = typed(m, text("p"), text("ä"), text("s"), backspace, text("s"), tea.PasteMsg{Content: "word\r\n"})
	if !m.Equal([]byte("päsword")) {
		t.Fatalf("typed %q", m.s.buf[:m.s.n])
	}
	if v := m.View(); strings.Contains(v, "p") || strings.Count(v, "•") != 7 {
		t.Errorf("view %q: want seven echo characters and nothing typed", v)
	}
	got := m.Take()
	defer securemem.Free(got)
	if string(got) != "päsword" || m.Len() != 0 {
		t.Errorf("took %q, left %d", got, m.Len())
	}
}

func TestGrowsPastFirstBuffer(t *testing.T) {
	m := New()
	m.Focus()
	long := strings.Repeat("x", 500)
	for _, r := range long {
		m = typed(m, text(string(r)))
	}
	if !m.Equal([]byte(long)) {
		t.Fatalf("typed %d bytes, want %d", m.Len(), len(long))
	}
	m.Reset()
	if m.Len() != 0 {
		t.Error("reset left something")
	}
}

func TestIgnoresKeysWhenBlurredOrModified(t *testing.T) {
	m := New()
	m = typed(m, text("a"))
	m.Focus()
	m = typed(m, tea.KeyPressMsg{Text: "b", Code: 'b', Mod: tea.ModCtrl}, tea.KeyPressMsg{Code: tea.KeyLeft})
	if m.Len() != 0 {
		t.Errorf("typed %q", m.s.buf[:m.s.n])
	}
	m = typed(m, tea.KeyPressMsg{Text: "B", Code: 'b', Mod: tea.ModShift})
	if !m.Equal([]byte("B")) {
		t.Errorf("shift: typed %q", m.s.buf[:m.s.n])
	}
	m = typed(m, tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	if m.Len() != 0 {
		t.Error("ctrl+u left something")
	}
}

func TestPlaceholderAndWidth(t *testing.T) {
	m := New()
	m.Placeholder = "passphrase"
	m.Width = 3
	if v := m.View(); !strings.Contains(v, "passphrase") {
		t.Errorf("view %q: want the placeholder", v)
	}
	m.Focus()
	m = typed(m, text("a"), text("b"), text("c"), text("d"))
	if v := m.View(); strings.Count(v, "•") != 3 {
		t.Errorf("view %q: want three echo characters", v)
	}
}
