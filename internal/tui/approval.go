package tui

import (
	"context"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	zone "github.com/lrstanley/bubblezone"
	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/approval"
)

// approvalGuard is how long a new prompt takes no key or click: what is being
// typed when it comes up is not an answer.
const approvalGuard = 700 * time.Millisecond

// approvalStateMsg is the agent's waiting requests, as followed.
type approvalStateMsg struct{ state agent.ApprovalState }

// approvalAnsweredMsg is the result of answering the request id.
type approvalAnsweredMsg struct {
	id  string
	err error
}

// approvalPrompt is the popup over every tab that asks whether a program may
// use a key. While the TUI runs it is one of the front ends the agent asks.
type approvalPrompt struct {
	socketPath string
	states     chan agent.ApprovalState

	shown    *agent.ApprovalRequest
	since    time.Time // when shown came up
	answered map[string]bool
	buttons  ButtonRow
	answers  []agent.ApprovalAnswer // what the buttons stand for
	prefix   string
}

func newApprovalPrompt(socketPath string) *approvalPrompt {
	return &approvalPrompt{
		socketPath: socketPath,
		states:     make(chan agent.ApprovalState),
		answered:   map[string]bool{},
		prefix:     zone.NewPrefix() + "approval-",
	}
}

// start follows the agent for as long as the program runs.
func (p *approvalPrompt) start() tea.Cmd {
	go approval.Follow(context.Background(), func() string { return p.socketPath }, func(s agent.ApprovalState) { p.states <- s })
	return p.next()
}

func (p *approvalPrompt) next() tea.Cmd {
	return func() tea.Msg { return approvalStateMsg{<-p.states} }
}

// take shows the oldest request that is not answered yet, or none.
func (p *approvalPrompt) take(s agent.ApprovalState) {
	var first *agent.ApprovalRequest
	waiting := map[string]bool{}
	for i := range s.Pending {
		r := &s.Pending[i]
		waiting[r.ID] = true
		if first == nil && !p.answered[r.ID] && !r.Verifying {
			first = r
		}
	}
	for id := range p.answered {
		if !waiting[id] {
			delete(p.answered, id)
		}
	}
	if first == nil {
		p.shown = nil
		return
	}
	if p.shown != nil && p.shown.ID == first.ID {
		return
	}
	p.shown, p.since = first, time.Now()
	labels := []string{"Deny", "Allow once"}
	p.answers = []agent.ApprovalAnswer{{}, {Allow: true, Scope: agent.ScopeOnce}}
	if first.Cacheable {
		labels = append(labels, "15 minutes", "Until lock")
		p.answers = append(p.answers, agent.ApprovalAnswer{Allow: true, Scope: agent.Scope15m}, agent.ApprovalAnswer{Allow: true, Scope: agent.ScopeUntilLock})
	}
	p.buttons = NewButtonRow(labels...) // Deny is the one a stray enter presses
	p.buttons.ZonePrefix, p.buttons.Focused = p.prefix, true
}

// update handles msg while a request is shown, reporting whether it was the
// prompt's to handle.
func (p *approvalPrompt) update(msg tea.Msg) (handled bool, cmd tea.Cmd) {
	if p.shown == nil {
		return false, nil
	}
	guarded := time.Since(p.since) < approvalGuard
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		key := msg.String()
		switch {
		case key == "ctrl+c":
			return false, nil
		case guarded:
		case key == "left" || key == "shift+tab":
			p.buttons.Left()
		case key == "right" || key == "tab":
			p.buttons.Right()
		case key == "esc":
			return true, p.answer(0)
		case key == "enter":
			return true, p.answer(p.buttons.Active)
		}
		return true, nil
	case tea.MouseClickMsg:
		if msg.Button == tea.MouseLeft && !guarded {
			if i := p.buttons.HandleMouse(msg.X, msg.Y); i >= 0 {
				return true, p.answer(i)
			}
		}
		return true, nil
	case tea.MouseReleaseMsg:
		return true, nil
	}
	return false, nil
}

func (p *approvalPrompt) answer(i int) tea.Cmd {
	a := p.answers[i]
	a.ID = p.shown.ID
	p.answered[a.ID] = true
	p.shown = nil
	socketPath := p.socketPath
	return func() tea.Msg { return approvalAnsweredMsg{a.ID, approval.Answer(socketPath, a)} }
}

func (p *approvalPrompt) view(st Styles, w, h int) string {
	title := st.SectionTitleStyle.Render(" A program asks to use a key")
	box := st.WarnBorderStyle.Width(min(SectionInnerWidth(w), 100)).Render(strings.Join(approval.Lines(*p.shown), "\n"))
	hint := st.DimStyle.Render(" ←/→ choose, enter answer, esc deny")
	body := lipgloss.JoinVertical(lipgloss.Left, title, box, "", " "+p.buttons.View(st), hint)
	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, body)
}
