package cli

import (
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/vault"
	"github.com/spf13/cobra"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func newAddCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "add <key_paths...>",
		Example: "sshush add ~/.ssh/id_ed25519 ~/.ssh/id_rsa",
		Short:   "Add key(s) to the running agent",
		Long: "Add private key file(s) to sshushd by filepath: OpenSSH, PEM, PKCS#8 or PuTTY .ppk. " +
			"A key protected by a passphrase is decrypted here, after asking for it; the agent only receives the decrypted key. " +
			"When the agent is a vault, keys are stored with autoload on by default so they load after daemon restart; " +
			"use --no-autoload to keep the key only for this session.",
		RunE: runAdd,
	}
	cmd.Flags().Bool("no-autoload", false, "when the agent is a vault, add the key without autoload (session-only until restart)")
	cmd.Flags().BoolP("confirm", "C", false, "ask before every use of the key, as ssh-add -c does")
	cmd.Flags().StringP("lifetime", "t", "", "forget the key after this long, as ssh-add -t does: seconds, or 30m, 8h, 1w2d; a vault that does not already hold it deletes it then")
	return cmd
}

func runAdd(cmd *cobra.Command, args []string) error {
	cfg := configFrom(cmd)
	if cfg == nil {
		return style.NewOutput().Error("config not loaded").AsError()
	}
	paths := args
	if len(paths) == 0 {
		cmd.Usage()
		return style.NewOutput().Error("at least one key path is required").AsError()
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
	noAutoload, _ := cmd.Flags().GetBool("no-autoload")
	autoload := !noAutoload
	confirm, _ := cmd.Flags().GetBool("confirm")
	var lifetime uint32
	if cmd.Flags().Changed("lifetime") {
		s, _ := cmd.Flags().GetString("lifetime")
		d, err := parseLifetime(s)
		if err != nil {
			return style.NewOutput().Error(err.Error()).AsError()
		}
		lifetime = agent.LifetimeSecs(d)
	}

	backend, backendErr := session.Backend()
	before, err := session.List()
	if err != nil {
		if down := windowsAgentDown(cfg); down != nil {
			return down
		}
		return style.NewOutput().Error("failed to list keys from socket").AsError()
	}
	ask := keyPassphrasePrompt()
	out := style.NewOutput()
	for _, arg := range paths {
		path := utils.ExpandHomeDirectory(arg)
		if _, err := os.Stat(path); err != nil {
			resolved, resolveErr := resolveKeyPathByComment(arg, cfg)
			if resolveErr != nil {
				return resolveErr
			}
			path = utils.ExpandHomeDirectory(resolved)
		}
		if backendErr == nil && backend.Mode == "vault" {
			err := addToVault(session, path, autoload, confirm, lifetime, ask)
			if err != nil {
				msg := "failed to add key: " + describeKeyLoadError(err)
				if errors.Is(err, agent.ErrVaultLocked) {
					msg = "vault is locked; unlock first with 'sshush unlock' or 'sshush vault unlock-recovery'"
				}
				return style.NewOutput().Error(msg).AsError()
			}
			continue
		}
		pub, comment, raw, err := agent.ParseKeyFromPathWithPassphrase(path, ask)
		if err != nil {
			return style.NewOutput().Error(utils.DisplayPath(path) + ": " + describeKeyLoadError(err)).AsError()
		}
		agent.RegisterFilepath(ssh.FingerprintSHA256(pub), path)
		if err := session.Add(sshagent.AddedKey{PrivateKey: raw, Comment: comment, ConfirmBeforeUse: confirm, LifetimeSecs: lifetime}); err != nil {
			return style.NewOutput().Error("failed to add key to socket").AsError()
		}
		if noAutoload {
			out.Warn("--no-autoload has no effect (agent is not a vault)")
		}
	}
	out.PrintErr()
	after, _ := session.List()
	printKeysDiff(agentKeysToEntries(before), agentKeysToEntries(after)).Print()
	return nil
}

// addToVault adds the key file at path to the vault. Constraints are given the
// way ssh-add gives them, which adds the key for this session; one to be kept
// is then added again, which takes away none of what must be asked.
func addToVault(session *agent.Session, path string, autoload, confirm bool, lifetime uint32, ask keys.PassphraseFunc) error {
	if confirm || lifetime > 0 {
		_, comment, raw, err := agent.ParseKeyFromPathWithPassphrase(path, ask)
		if err != nil {
			return err
		}
		if err := session.Add(sshagent.AddedKey{PrivateKey: raw, Comment: comment, ConfirmBeforeUse: confirm, LifetimeSecs: lifetime}); err != nil {
			if b, berr := session.Backend(); berr == nil && b.VaultLocked {
				return agent.ErrVaultLocked
			}
			return err
		}
		if lifetime > 0 {
			return nil
		}
		block, err := ssh.MarshalPrivateKey(raw, comment)
		if err != nil {
			return err
		}
		defer clear(block.Bytes)
		plain := pem.EncodeToMemory(block)
		defer clear(plain)
		return vault.AddPrivateKeyPEM(session, plain, path, autoload)
	}
	return vault.AddPrivateKeyFileWithPassphrase(session, path, autoload, ask)
}

func resolveKeyPathByComment(comment string, cfg *config.Config) (string, error) {
	if cfg == nil {
		return "", style.NewOutput().Error(fmt.Sprintf("no key file matches %q", comment)).AsError()
	}
	for _, path := range cfg.KeyPaths {
		info, err := keys.ReadPublic(path)
		if err != nil {
			continue
		}
		if info.Comment == comment {
			return path, nil
		}
	}
	return "", style.NewOutput().Error(fmt.Sprintf("no configured key matches %q", comment)).AsError()
}
