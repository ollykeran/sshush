package cli

import (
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
			if err := vault.AddPrivateKeyFileWithPassphrase(session, path, autoload, ask); err != nil {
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
		if err := session.Add(sshagent.AddedKey{PrivateKey: raw, Comment: comment}); err != nil {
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
