package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/style"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// ListKeys prints the keyring's keys to stdout.
func ListKeys(keyring sshagent.Agent) error {
	return ListKeysTo(keyring, os.Stdout)
}

// AppendKeysTo appends the agent's key lines to an existing Output builder.
// When the agent has no keys and reports a vault backend, shows a vault-specific
// message instead of the generic empty key list.
func AppendKeysTo(session *agent.Session, out *style.Output) error {
	keys, err := session.List()
	if err != nil {
		return fmt.Errorf("cli: list keys from keyring: %w", err)
	}
	if len(keys) == 0 {
		// Detect vault-at-socket even when config omits vault_path (e.g. stale config vs running daemon).
		if backend, err := session.Backend(); err == nil && backend.Mode == "vault" {
			if backend.VaultLocked {
				out.Warn("Vault is locked (identities stay on disk; run sshush unlock or enter passphrase on start).")
				return nil
			}
			out.Warn("no keys loaded in vault (unlocked but empty).")
			return nil
		}
		out.Warn("no keys loaded")
		return nil
	}
	maxTypeLen := 0
	for _, key := range keys {
		if l := len(key.Type()); l > maxTypeLen {
			maxTypeLen = l
		}
	}
	for _, key := range keys {
		out.Add(style.Highlight(fmt.Sprintf("%-*s  %s  %s", maxTypeLen, key.Type(), agent.KeyFingerprint(key), key.Comment)))
	}
	return nil
}

// ListKeysTo writes the keyring's keys to w. Used for tests.
func ListKeysTo(keyring sshagent.Agent, w io.Writer) error {
	keys, err := keyring.List()
	if err != nil {
		return fmt.Errorf("cli: list keys from keyring: %w", err)
	}
	return ListKeysSnapshotTo(keys, w)
}

// ListKeysSnapshotTo writes a pre-fetched key list to w.
func ListKeysSnapshotTo(keys []*sshagent.Key, w io.Writer) error {
	if len(keys) == 0 {
		style.NewOutput().Warn("no keys loaded").PrintTo(w)
		return nil
	}
	maxTypeLen := 0
	for _, key := range keys {
		if l := len(key.Type()); l > maxTypeLen {
			maxTypeLen = l
		}
	}
	out := style.NewOutput()
	for _, key := range keys {
		out.Add(style.Highlight(fmt.Sprintf("%-*s  %s  %s", maxTypeLen, key.Type(), agent.KeyFingerprint(key), key.Comment)))
	}
	out.PrintTo(w)
	return nil
}

type diffEntry struct {
	fp      string
	comment string
	keyType string
}

// id tells a key from its certificates, which have its fingerprint.
func (e diffEntry) id() string {
	if strings.Contains(e.keyType, "-cert-v01@") {
		return e.fp + " cert"
	}
	return e.fp
}

func agentKeysToEntries(keys []*sshagent.Key) []diffEntry {
	entries := make([]diffEntry, len(keys))
	for i, k := range keys {
		entries[i] = diffEntry{fp: agent.KeyFingerprint(k), comment: k.Comment, keyType: k.Type()}
	}
	return entries
}

// printKeysDiff returns an Output containing the diff between two key snapshots.
// Added (+), removed (-), and unchanged (=) keys are always shown.
func printKeysDiff(before, after []diffEntry) *style.Output {
	beforeByFP := make(map[string]diffEntry, len(before))
	for _, e := range before {
		beforeByFP[e.id()] = e
	}
	afterByFP := make(map[string]diffEntry, len(after))
	for _, e := range after {
		afterByFP[e.id()] = e
	}

	maxTypeLen := 0
	for _, e := range before {
		if l := len(e.keyType); l > maxTypeLen {
			maxTypeLen = l
		}
	}
	for _, e := range after {
		if l := len(e.keyType); l > maxTypeLen {
			maxTypeLen = l
		}
	}
	fmtStr := "%-*s  %s  %s"

	var added, removed, unchanged []string
	for id, e := range afterByFP {
		line := fmt.Sprintf(fmtStr, maxTypeLen, e.keyType, e.fp, e.comment)
		if _, exists := beforeByFP[id]; !exists {
			added = append(added, style.Success("+ "+line))
		} else {
			unchanged = append(unchanged, style.Highlight("= "+line))
		}
	}
	for id, e := range beforeByFP {
		if _, exists := afterByFP[id]; !exists {
			line := fmt.Sprintf(fmtStr, maxTypeLen, e.keyType, e.fp, e.comment)
			removed = append(removed, style.Err("- "+line))
		}
	}

	out := style.NewOutput()
	if len(added) == 0 && len(removed) == 0 {
		out.Success("* sshushd no changes")
	}
	for _, e := range after {
		if _, existed := beforeByFP[e.id()]; !existed {
			out.Success("* sshushd key added: " + e.comment)
		}
	}
	for _, e := range before {
		if _, exists := afterByFP[e.id()]; !exists {
			out.Success("* sshushd key removed: " + e.comment)
		}
	}
	if len(added) > 0 || len(removed) > 0 {
		out.Spacer()
	}
	for _, s := range added {
		out.Add(s)
	}
	for _, s := range removed {
		out.Add(s)
	}
	for _, s := range unchanged {
		out.Add(s)
	}
	return out
}

// printCommentDiff returns an Output showing old (removed) and new (added) comment
// in the same style as printKeysDiff.
func printCommentDiff(oldComment, newComment string) *style.Output {
	out := style.NewOutput()
	if oldComment != "" {
		out.Add(style.Err("- " + oldComment))
	}
	if newComment != "" {
		out.Add(style.Success("+ " + newComment))
	}
	return out
}
