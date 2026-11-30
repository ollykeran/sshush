package tui

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/vault"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func TestVaultScreen_editsDetails(t *testing.T) {
	socketPath, vaultPath, store := startVaultAgentWithPath(t, []byte("correct horse battery staple 1!"))
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := agent.Open(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Add(sshagent.AddedKey{PrivateKey: priv, Comment: "k"}); err != nil {
		t.Fatal(err)
	}
	sk := NewSkeleton()
	v := NewVaultScreen(sk, "", socketPath, vaultPath)
	v.Update(listVaultIdentitiesCmd(vaultPath, socketPath)())

	v.Update(tea.KeyPressMsg{Code: 'T', Text: "T"})
	if !v.HasModal() || !v.HasActiveTextInput() {
		t.Fatal("T opens no prompt")
	}
	v.metaInput.SetValue("corp, laptop")
	_, cmd := v.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if cmd == nil || v.HasModal() {
		t.Fatal("enter did not save it")
	}
	if msg := cmd().(vaultOpResultMsg); msg.err != nil {
		t.Fatal(msg.err)
	}
	ids, err := vault.ListIdentities(store)
	if err != nil || len(ids) != 1 || strings.Join(ids[0].Meta.Tags, " ") != "corp laptop" {
		t.Fatalf("stored %+v, %v", ids, err)
	}
	v.Update(listVaultIdentitiesCmd(vaultPath, socketPath)())
	if line := v.metaLine(200); !strings.Contains(line, "Tags: corp, laptop") {
		t.Errorf("shown: %q", line)
	}

	// What is no date is not saved, and the prompt stays.
	v.Update(tea.KeyPressMsg{Code: 'E', Text: "E"})
	v.metaInput.SetValue("tomorrow")
	if _, cmd := v.Update(tea.KeyPressMsg{Code: tea.KeyEnter}); cmd != nil || !v.HasModal() || !v.statusErr {
		t.Error("took what is no date")
	}
	v.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if v.HasModal() {
		t.Error("esc did not close it")
	}
}
