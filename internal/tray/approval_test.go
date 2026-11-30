package tray

import (
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/ollykeran/sshush/internal/agent"
)

func TestApprovalTemplate(t *testing.T) {
	r := agent.ApprovalRequest{ID: "a", KeyFP: "SHA256:k", KeyComment: "work", Cacheable: true,
		Client: agent.Client{Via: agent.ViaPipe, Exe: `C:\Git\git.exe`, Parents: `C:\Code\Code.exe`}}
	text := func(r agent.ApprovalRequest, s agent.ApprovalState) string {
		return string(utf16.Decode(approvalTemplate(r, s)))
	}
	got := text(r, agent.ApprovalState{Remember: agent.Scope1h, Method: "hello"})
	for _, want := range []string{"git.exe asks to use work", "git.exe ← Code.exe", `C:\Git\git.exe`, "Allow 1 &hour", "Allow until", "&any program", "Windows Hello"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	r.Cacheable = false
	if got := text(r, agent.ApprovalState{}); strings.Contains(got, "until &lock") || strings.Contains(got, "&any program") || !strings.Contains(got, "&Allow once") {
		t.Error("one not to be remembered offers to")
	}
	r.Cacheable, r.Via = true, agent.ViaForwarded
	if strings.Contains(text(r, agent.ApprovalState{}), "&any program") {
		t.Error("a forwarded one offers to allow any program")
	}
}

func TestApprovalAnswer(t *testing.T) {
	for id, want := range map[uint16]agent.ApprovalAnswer{
		idApproveOnce:      {Allow: true, Scope: agent.ScopeOnce},
		idApproveTimed:     {Allow: true, Scope: agent.Scope15m, AllApps: true},
		idApproveUntilLock: {Allow: true, Scope: agent.ScopeUntilLock, AllApps: true},
		idCancel:           {},
	} {
		if got := approvalAnswer(id, agent.ScopeUntilLock, true); got != want {
			t.Errorf("%d: %+v", id, got)
		}
	}
}

func TestApprovalQueue(t *testing.T) {
	var q approvalQueue
	if _, _, ok := q.next(); ok {
		t.Error("something waits at first")
	}
	s := agent.ApprovalState{Pending: []agent.ApprovalRequest{{ID: "v", Verifying: true}, {ID: "a"}, {ID: "b"}}}
	q.set(s)
	if r, _, ok := q.next(); !ok || r.ID != "a" || !q.waits("a") || q.waits("v") {
		t.Errorf("next %+v", r)
	}
	q.answer("a")
	q.set(s) // the agent has not heard yet
	if r, _, _ := q.next(); r.ID != "b" {
		t.Errorf("after an answer: %+v", r)
	}
	q.set(agent.ApprovalState{})
	if q.waits("b") || len(q.answered) != 0 {
		t.Error("kept what no longer waits")
	}
}
