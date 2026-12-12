package tui

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/securemem"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/vault"
)

// errAskAgain is what the TUI's one-shot passphrase answer returns when the
// loader asks a second time: the passphrase given was wrong, and the prompt
// opens again.
var errAskAgain = errors.New("tui: wrong passphrase")

// encryptedPending is the pending keys a passphrase would unlock.
func encryptedPending(pending []agent.PendingKey) []agent.PendingKey {
	var out []agent.PendingKey
	for _, p := range pending {
		if p.Reason == agent.PendingEncrypted {
			out = append(out, p)
		}
	}
	return out
}

// unlockAgentOrKey is what u does: unlock a locked agent, or else ask for
// the passphrase of the first key waiting for one, or else unlock the agent
// (a keys-mode agent's lock state is not known until tried).
func (s *AgentScreen) unlockAgentOrKey() tea.Cmd {
	if !(s.vaultKnown && s.vaultLocked) {
		if enc := encryptedPending(s.pending); len(enc) > 0 {
			p := enc[0]
			s.passKey = keyNeedsPassphraseMsg{path: p.Path, name: p.Name()}
			return s.startPassphrase("key")
		}
	}
	return s.startPassphrase("unlock")
}

// renderPending is the line under Loaded Keys naming the keys waiting for a
// passphrase and the files that could not be read; "" when there are none.
func (s *AgentScreen) renderPending() string {
	if len(s.pending) == 0 {
		return ""
	}
	st := s.sk.Styles()
	var waiting, broken []string
	for _, p := range s.pending {
		if p.Reason == agent.PendingEncrypted {
			waiting = append(waiting, p.Name())
		} else {
			broken = append(broken, filepath.Base(p.Path)+" ("+p.Reason+")")
		}
	}
	var lines []string
	if len(waiting) > 0 {
		lines = append(lines, st.WarnStyle.Render(" Needs passphrase: "+strings.Join(waiting, ", ")+"  [u]nlock"))
	}
	if len(broken) > 0 {
		lines = append(lines, st.DimStyle.Render(" Not loaded: "+strings.Join(broken, ", ")))
	}
	return "\n" + strings.Join(lines, "\n")
}

// addKeyWithPassphraseCmd decrypts the key file with pass and adds it to the
// agent, into the vault with autoload when the agent is a vault. A wrong
// passphrase asks again.
func addKeyWithPassphraseCmd(socketPath string, key keyNeedsPassphraseMsg, pass []byte) tea.Cmd {
	return func() tea.Msg {
		defer securemem.Free(pass)
		session, err := agent.Open(socketPath)
		if err != nil {
			return agentStatusMsg{text: "add failed: " + err.Error(), isErr: true}
		}
		defer session.Close()
		given := false
		ask := func(string) ([]byte, error) {
			if given || len(pass) == 0 {
				return nil, errAskAgain
			}
			given = true
			out := securemem.New(len(pass))
			copy(out, pass)
			return out, nil
		}
		backend, backendErr := session.Backend()
		if backendErr == nil && backend.Mode == "vault" {
			err = vault.AddPrivateKeyFileWithPassphrase(session, key.path, true, ask)
		} else {
			err = session.AddKeyFromPathWithPassphrase(key.path, ask)
		}
		switch {
		case errors.Is(err, errAskAgain):
			key.wrong = true
			return key
		case errors.Is(err, keys.ErrWrongPassphrase):
			key.wrong = true
			return key
		case err != nil:
			return agentStatusMsg{text: fmt.Sprintf("add %s failed: %v", key.name, err), isErr: true}
		}
		return agentStatusMsg{text: "key unlocked: " + utils.DisplayPath(key.path)}
	}
}
