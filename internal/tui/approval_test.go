package tui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/ollykeran/sshush/internal/agent"
)

func TestApprovalPrompt(t *testing.T) {
	sk, _ := NewAgentTestSkeleton()
	p := newApprovalPrompt("")
	sk.approval = p
	request := func(id string, cacheable bool) agent.ApprovalRequest {
		return agent.ApprovalRequest{ID: id, KeyFP: "SHA256:k", KeyComment: "work", Cacheable: cacheable,
			Client: agent.Client{Exe: "/bin/git", Parents: "/bin/code"}}
	}
	send := func(msg tea.Msg) tea.Cmd {
		_, cmd := sk.Update(msg)
		return cmd
	}
	enter := tea.KeyPressMsg{Code: tea.KeyEnter}
	state := agent.ApprovalState{Pending: []agent.ApprovalRequest{request("a", true), request("b", false)}}
	send(approvalStateMsg{state})
	if v := sk.View().Content; !strings.Contains(v, "git ← code") || !strings.Contains(v, "15 minutes") {
		t.Fatalf("not shown:\n%s", v)
	}
	// What is typed as it comes up is no answer.
	if send(enter); p.shown == nil {
		t.Fatal("answered at once")
	}
	p.since = time.Now().Add(-time.Minute)
	send(tea.KeyPressMsg{Code: 'q', Text: "q"})
	if sk.quitting || p.shown == nil {
		t.Fatal("a key meant for the prompt reached the tab")
	}
	send(tea.KeyPressMsg{Code: tea.KeyRight})
	if a := p.answers[p.buttons.Active]; !a.Allow || a.Scope != agent.ScopeOnce {
		t.Errorf("right of Deny is %+v", a)
	}
	if send(tea.KeyPressMsg{Code: tea.KeyLeft}); p.answers[p.buttons.Active].Allow {
		t.Error("the first button allows")
	}
	if send(enter) == nil || p.shown != nil || !p.answered["a"] {
		t.Fatal("enter did not answer")
	}
	// The next one, whose answer is not remembered.
	p.take(state)
	if p.shown == nil || p.shown.ID != "b" || len(p.answers) != 2 {
		t.Errorf("next: %+v, %v", p.shown, p.answers)
	}
	p.take(agent.ApprovalState{})
	if p.shown != nil || len(p.answered) != 0 {
		t.Error("shown after it was answered elsewhere")
	}
}
