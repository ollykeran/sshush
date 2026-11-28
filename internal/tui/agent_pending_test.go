package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/ollykeran/sshush/internal/agent"
)

func TestAgentPendingKeysShownAndUUnlocksThem(t *testing.T) {
	_, a := newAgentTestSkeleton()
	a.width, a.height = 100, 40
	updated, _ := a.Update(agentKeysMsg{pending: []agent.PendingKey{
		{Path: "/home/me/.ssh/id_work", Reason: agent.PendingEncrypted, Comment: "work"},
		{Path: "/home/me/.ssh/broken", Reason: agent.PendingBadFormat},
	}})
	a = updated.(*AgentScreen)

	view := a.View().Content
	if !strings.Contains(view, "Needs passphrase: work") || !strings.Contains(view, "broken (bad format)") {
		t.Fatalf("view does not show the pending keys:\n%s", view)
	}
	if !strings.Contains(a.status, "waiting for a passphrase") {
		t.Fatalf("status = %q", a.status)
	}

	updated, _ = a.Update(tea.KeyPressMsg{Code: 'u', Text: "u"})
	a = updated.(*AgentScreen)
	if !a.showPass || a.passAction != "key" || a.passKey.path != "/home/me/.ssh/id_work" {
		t.Fatalf("u: showPass=%v action=%q key=%+v", a.showPass, a.passAction, a.passKey)
	}
	if v := a.View().Content; !strings.Contains(v, "Passphrase for work") {
		t.Fatalf("prompt view:\n%s", v)
	}

	// A wrong passphrase comes back as a fresh ask.
	updated, _ = a.Update(keyNeedsPassphraseMsg{path: "/home/me/.ssh/id_work", name: "work", wrong: true})
	a = updated.(*AgentScreen)
	if v := a.View().Content; !strings.Contains(v, "Wrong passphrase. Try again for work") {
		t.Fatalf("retry view:\n%s", v)
	}
}

func TestAgentUUnlocksVaultWhenLocked(t *testing.T) {
	_, a := newAgentTestSkeleton()
	a.pending = []agent.PendingKey{{Path: "/k", Reason: agent.PendingEncrypted}}
	a.vaultKnown, a.vaultLocked = true, true
	updated, _ := a.Update(tea.KeyPressMsg{Code: 'u', Text: "u"})
	a = updated.(*AgentScreen)
	if a.passAction != "unlock" {
		t.Fatalf("passAction = %q, want unlock", a.passAction)
	}
}

// TestGlobalUUnlocksAPendingKey covers u pressed as the app sees it, through
// the Skeleton's global hotkey rather than the Agent page's own keys.
func TestGlobalUUnlocksAPendingKey(t *testing.T) {
	_, a := newAgentTestSkeleton()
	a.pending = []agent.PendingKey{{Path: "/k", Reason: agent.PendingEncrypted, Comment: "k"}}
	handled, _, _ := a.HandleGlobalKey("u", false)
	if !handled || a.passAction != "key" || a.passKey.path != "/k" {
		t.Fatalf("handled=%v action=%q key=%+v", handled, a.passAction, a.passKey)
	}
}
