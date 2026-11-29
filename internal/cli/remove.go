package cli

import (
	"errors"
	"fmt"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/spf13/cobra"
	ssh "golang.org/x/crypto/ssh"
)

func newRemoveCommand() *cobra.Command {
	return &cobra.Command{
		Use:     "remove [key-path|comment...]",
		Short:   "Remove key(s) from the running agent",
		Example: "sshush remove ~/.ssh/id_ed25519 ~/.ssh/id_rsa",
		Long:    "Remove key(s) from the running agent by file path or comment.",
		RunE:    runRemove,
	}
}

func runRemove(cmd *cobra.Command, args []string) error {
	cfg := configFrom(cmd)
	if cfg == nil {
		return style.NewOutput().Error("config not loaded").AsError()
	}
	if len(args) == 0 {
		cmd.Usage()
		return nil
	}
	socketPath, err := getSocketPath(cfg)
	if err != nil {
		return fmt.Errorf("cli: get socket path: %w", err)
	}
	session, err := agent.Open(socketPath)
	if err != nil {
		return fmt.Errorf("cli: list keys from socket: %w", err)
	}
	defer session.Close()
	before, err := session.List()
	if err != nil {
		if down := windowsAgentDown(cfg); down != nil {
			return down
		}
		return fmt.Errorf("cli: list keys from socket: %w", err)
	}
	wantFP := make(map[string]bool)
	for _, arg := range args {
		keyPath := utils.ExpandHomeDirectory(arg)
		if info, err := keys.ReadPublic(keyPath); err == nil {
			wantFP[ssh.FingerprintSHA256(info.PublicKey)] = true
			continue
		} else if errors.Is(err, keys.ErrNoPublicKey) {
			return style.NewOutput().Error(err.Error()).AsError()
		}
		matched := false
		for _, key := range before {
			fp := agent.KeyFingerprint(key)
			if key.Comment == arg || fp == arg {
				wantFP[fp] = true
				matched = true
			}
		}
		if !matched {
			return style.NewOutput().Error(fmt.Sprintf("no loaded key matches %q", arg)).AsError()
		}
	}
	for _, key := range before {
		if fp := agent.KeyFingerprint(key); wantFP[fp] {
			delete(wantFP, fp) // its certificates go with it
			if _, err := session.RemoveByFingerprint(fp); err != nil {
				return style.NewOutput().Error(fmt.Sprintf("remove %s: %v", key.Comment, err)).AsError()
			}
		}
	}
	after, _ := session.List()
	printKeysDiff(agentKeysToEntries(before), agentKeysToEntries(after)).Print()
	return nil
}
