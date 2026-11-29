package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/spf13/cobra"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
	"golang.org/x/term"
)

func newUnlockKeyCommand() *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "unlock-key [fingerprint|comment|path...]",
		Short: "Give the agent a key from key_paths that needs its passphrase",
		Example: "sshush unlock-key id_ed25519\n" +
			"sshush unlock-key --all",
		Long: "In keys mode the agent cannot ask for passphrases, so a passphrase-protected file in [agent].key_paths " +
			"is left out at startup, or with [agent].encrypted_keys = \"deferred\" listed but unusable, until it is " +
			"unlocked. This asks for the passphrase, decrypts the key here and gives the agent the decrypted key.\n\n" +
			"With no arguments it lists the keys that are waiting; name them by fingerprint, comment or file, or pass --all.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runUnlockKey(cmd, args, all)
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "unlock every key waiting for its passphrase")
	return cmd
}

func runUnlockKey(cmd *cobra.Command, args []string, all bool) error {
	cfg := configFrom(cmd)
	if cfg == nil {
		return style.NewOutput().Error("config not loaded").AsError()
	}
	socketPath, err := getSocketPath(cfg)
	if err != nil {
		return style.NewOutput().Error("failed to get socket path").AsError()
	}
	session, err := agent.Open(socketPath)
	if err != nil {
		return style.NewOutput().Error("Agent not running. Please start the agent with 'sshush start'").AsError()
	}
	defer session.Close()

	pending, err := session.PendingKeys()
	switch {
	case errors.Is(err, agent.ErrOpUnknown):
		return style.NewOutput().Error("the agent is a vault: its keys are unlocked with 'sshush unlock'").AsError()
	case errors.Is(err, agent.ErrOpUnsupported):
		return style.NewOutput().Error("the agent does not keep a list of keys waiting for a passphrase (it is not sshushd, or an older one; restart it)").AsError()
	case errors.Is(err, agent.ErrVaultLocked):
		return style.NewOutput().Error("the agent is locked; run 'sshush unlock' first").AsError()
	case err != nil:
		return style.NewOutput().Error("ask the agent for its pending keys: " + err.Error()).AsError()
	}
	encrypted := encryptedPending(pending)

	if len(args) == 0 && !all {
		out := style.NewOutput()
		if len(pending) == 0 {
			out.Success("no key is waiting for its passphrase")
			out.Print()
			return nil
		}
		appendPendingList(out, pending)
		if len(encrypted) > 0 {
			out.Spacer()
			out.Info("unlock one with 'sshush unlock-key <comment>', or all with 'sshush unlock-key --all'")
		}
		out.Print()
		return nil
	}

	targets := encrypted
	if !all {
		targets = nil
		for _, arg := range args {
			p, err := matchPending(encrypted, arg)
			if err != nil {
				return style.NewOutput().Error(err.Error()).AsError()
			}
			targets = append(targets, p)
		}
	}
	if len(targets) == 0 {
		style.NewOutput().Success("no key is waiting for its passphrase").Print()
		return nil
	}
	out := style.NewOutput()
	failed := unlockPendingKeys(session, targets, out)
	out.Print()
	if failed > 0 {
		return style.NewOutput().Error(fmt.Sprintf("%d of %d keys not unlocked", failed, len(targets))).AsError()
	}
	return nil
}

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

// matchPending finds the pending key arg names: by fingerprint, comment, file
// path or file name.
func matchPending(pending []agent.PendingKey, arg string) (agent.PendingKey, error) {
	path := utils.ExpandHomeDirectory(arg)
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	var found []agent.PendingKey
	for _, p := range pending {
		abs, _ := filepath.Abs(p.Path)
		if arg == p.Fingerprint() || arg == p.Comment || filepath.Clean(path) == filepath.Clean(abs) || arg == filepath.Base(p.Path) {
			found = append(found, p)
		}
	}
	switch len(found) {
	case 0:
		return agent.PendingKey{}, fmt.Errorf("no key waiting for its passphrase matches %q (run 'sshush unlock-key' to list them)", arg)
	case 1:
		return found[0], nil
	}
	return agent.PendingKey{}, fmt.Errorf("%q matches %d keys; name it by fingerprint or path", arg, len(found))
}

// unlockPendingKeys asks for each key's passphrase, decrypts it and adds it
// to the agent, noting on out what happened. It returns how many failed.
func unlockPendingKeys(session *agent.Session, targets []agent.PendingKey, out *style.Output) int {
	ask := keyPassphrasePrompt()
	failed := 0
	for _, p := range targets {
		pub, comment, raw, err := agent.ParseKeyFromPathWithPassphrase(p.Path, ask)
		if err == nil && p.PublicKey != nil && ssh.FingerprintSHA256(pub) != p.Fingerprint() {
			err = errors.New("the file now holds a different key; run 'sshush reload'")
		}
		if err == nil {
			agent.RegisterFilepath(ssh.FingerprintSHA256(pub), p.Path)
			if err = session.Add(sshagent.AddedKey{PrivateKey: raw, Comment: comment}); err == nil {
				if _, certErr := session.AttachCertificateBeside(p.Path); certErr != nil {
					out.Warn("certificate not added: " + describeCertError(certErr))
				}
			}
		}
		if err != nil {
			failed++
			out.Error(fmt.Sprintf("%s: %s", p.Name(), describeKeyLoadError(err)))
			if errors.Is(err, errPassphraseCancelled) {
				break
			}
			continue
		}
		out.Success(fmt.Sprintf("unlocked %s (%s)", comment, ssh.FingerprintSHA256(pub)))
	}
	return failed
}

// appendPendingList adds a line per pending key to out.
func appendPendingList(out *style.Output, pending []agent.PendingKey) {
	out.Warn(fmt.Sprintf("%d key file(s) in key_paths not loaded:", len(pending)))
	for _, p := range pending {
		what := p.Reason
		switch p.Reason {
		case agent.PendingEncrypted:
			what = "needs its passphrase"
			if p.Deferred {
				what = "listed; needs its passphrase before it can sign"
			}
		case agent.PendingUnreadable, agent.PendingBadFormat:
			what = p.Reason + ": " + p.Detail
		}
		line := fmt.Sprintf("  %s  %s", utils.DisplayPath(p.Path), what)
		if fp := p.Fingerprint(); fp != "" {
			line += "  " + fp
		}
		out.Add(line)
	}
}

// printPendingHint says, on stderr, which key files the agent behind session
// could not load, if any. Agents without the list say nothing.
func printPendingHint(session *agent.Session) {
	pending, err := session.PendingKeys()
	if err != nil || len(pending) == 0 {
		return
	}
	out := style.NewOutput()
	out.Spacer()
	appendPendingList(out, pending)
	if len(encryptedPending(pending)) > 0 {
		out.Info("unlock them with 'sshush unlock-key --all'")
	}
	out.PrintErr()
}

// promptPendingKeys is what 'sshush start' does for the encrypted files in
// key_paths with [agent].encrypted_keys = "prompt": ask for each passphrase
// on the terminal, or, with no terminal or another setting, say which are
// waiting.
func promptPendingKeys(session *agent.Session, cfg *config.Config, out *style.Output) {
	pending, err := session.PendingKeys()
	if err != nil || len(pending) == 0 {
		return
	}
	encrypted := encryptedPending(pending)
	prompt := cfg.EncryptedKeys == "" || cfg.EncryptedKeys == config.EncryptedKeysPrompt
	if len(encrypted) == 0 || !prompt || !term.IsTerminal(int(os.Stdin.Fd())) {
		out.Spacer()
		appendPendingList(out, pending)
		if len(encrypted) > 0 {
			out.Info("unlock them with 'sshush unlock-key --all'")
		}
		return
	}
	var names []string
	for _, p := range encrypted {
		names = append(names, p.Name())
	}
	out.Spacer()
	out.Info("key_paths has passphrase-protected keys: " + strings.Join(names, ", "))
	// Printed now, so the prompts below come after it.
	out.PrintErr()
	*out = *style.NewOutput()
	unlockPendingKeys(session, encrypted, out)
}
