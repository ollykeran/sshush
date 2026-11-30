package cli

import (
	"bufio"
	"errors"
	"fmt"
	"strings"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/hostrules"
	"github.com/ollykeran/sshush/internal/sshconfig"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/spf13/cobra"
	ssh "golang.org/x/crypto/ssh"
)

func newSSHConfigCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ssh-config",
		Short: "Keep hosts, and which keys they are offered, in ~/.ssh/config",
		Long: "Keep a block of ~/.ssh/config. What is outside it is never touched, what changes is shown first, " +
			"and the file as it was is kept as config.bak.",
	}
	sync := &cobra.Command{
		Use:   "sync",
		Short: "Write the hosts of keys into ~/.ssh/config",
		Long: "Write the hosts keys are offered to ('sshush hosts') into ~/.ssh/config, with the public keys beside sshush's config. " +
			"The agent itself keeps keys from other hosts only for OpenSSH 8.9 and later; this works for any program that reads ssh config, " +
			"and has ssh offer those hosts no other key. Run it again when the hosts change.",
		Args: cobra.NoArgs,
		RunE: runSSHConfigSync,
	}
	add := &cobra.Command{
		Use:     "add <alias>",
		Short:   "Add a host to ~/.ssh/config, or change one added before",
		Example: "sshush ssh-config add web --host web.example.com --user me --key work\nsshush ssh-config add inner --host 10.0.0.2 --jump web",
		Args:    cobra.ExactArgs(1),
		RunE:    runSSHConfigAdd,
	}
	f := add.Flags()
	f.String("host", "", "the host's name or address")
	f.String("user", "", "who to sign in as")
	f.String("key", "", "the key to sign in with, by its fingerprint or comment")
	f.Int("port", 0, "the host's port")
	f.String("jump", "", "a host to go through")
	_ = add.MarkFlagRequired("host")
	remove := &cobra.Command{
		Use:   "remove [alias]",
		Short: "Take a host out of ~/.ssh/config again, or with --all everything sshush put there",
		Args:  cobra.MaximumNArgs(1),
		RunE:  runSSHConfigRemove,
	}
	remove.Flags().Bool("all", false, "everything sshush put there")
	for _, c := range []*cobra.Command{sync, add, remove} {
		c.Flags().BoolP("yes", "y", false, "make the change without asking")
		c.Flags().BoolP("dry-run", "n", false, "only show what would change")
	}
	cmd.AddCommand(sync, add, remove)
	return cmd
}

// editSSHConfig shows what change makes of ~/.ssh/config, asks, and makes it.
func editSSHConfig(cmd *cobra.Command, change func(string) (string, error), keys ...ssh.PublicKey) error {
	path, err := sshconfig.Path()
	if err != nil {
		return plainError(err)
	}
	e, err := sshconfig.Plan(path, change, keys...)
	if err != nil {
		return plainError(err)
	}
	dry, _ := cmd.Flags().GetBool("dry-run")
	yes, _ := cmd.Flags().GetBool("yes")
	if !e.Changes() {
		if !dry {
			if err := e.Apply(); err != nil { // the keys' files may have gone
				return plainError(err)
			}
		}
		style.NewOutput().Info(utils.DisplayPath(path) + " says that already").PrintErr()
		return nil
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "%s:\n", utils.DisplayPath(path))
	for l := range strings.Lines(e.Diff()) {
		fmt.Fprintln(out, audit.Clean(strings.TrimRight(strings.ReplaceAll(l, "\t", "    "), "\n")))
	}
	if dry {
		return nil
	}
	if !yes && !confirmWSL(bufio.NewReader(cmd.InOrStdin()), out, "Change it?") {
		return style.NewOutput().Error("nothing was changed").AsError()
	}
	if err := e.Apply(); err != nil {
		return plainError(err)
	}
	style.NewOutput().Success("changed " + utils.DisplayPath(path)).
		Info("The file as it was, if there was one, is " + utils.DisplayPath(path) + ".bak").PrintErr()
	return nil
}

// sshConfigRules is the rules of keys for ssh's config.
func sshConfigRules(list []hostrules.Key) (rules []sshconfig.Rule, keys []ssh.PublicKey) {
	for _, k := range list {
		if len(k.Hosts) > 0 {
			rules = append(rules, sshconfig.Rule{Public: k.Public, Comment: k.Comment, Hosts: k.Hosts})
			keys = append(keys, k.Public)
		}
	}
	return rules, keys
}

func runSSHConfigSync(cmd *cobra.Command, _ []string) error {
	s, _, list, err := allAgentKeys(cmd)
	if err != nil {
		return err
	}
	defer s.Close()
	if b, err := s.Backend(); err == nil && b.Mode == "vault" && b.VaultLocked {
		// It lists no keys, which would take every rule out.
		return style.NewOutput().Error("the vault is locked; unlock it first with 'sshush unlock'").AsError()
	}
	if len(list) == 0 {
		return style.NewOutput().Error("the agent holds no keys; add them first, or take the rules out with 'sshush ssh-config remove --all'").AsError()
	}
	rules, keys := sshConfigRules(list)
	return editSSHConfig(cmd, func(text string) (string, error) { return sshconfig.SetRules(text, rules) }, keys...)
}

func runSSHConfigAdd(cmd *cobra.Command, args []string) error {
	h := sshconfig.Host{Alias: args[0]}
	h.HostName, _ = cmd.Flags().GetString("host")
	h.User, _ = cmd.Flags().GetString("user")
	h.Port, _ = cmd.Flags().GetInt("port")
	h.Jump, _ = cmd.Flags().GetString("jump")
	var keys []ssh.PublicKey
	if name, _ := cmd.Flags().GetString("key"); name != "" {
		s, _, list, err := agentKeys(cmd)
		if err != nil {
			return err
		}
		defer s.Close()
		k, err := pickKey(list, name)
		if err != nil {
			return err
		}
		h.Public, h.Comment = k.Public, k.Comment
		keys = append(keys, k.Public)
	}
	if err := h.Check(); err != nil {
		return plainError(err)
	}
	return editSSHConfig(cmd, func(text string) (string, error) { return sshconfig.SetHost(text, h) }, keys...)
}

func runSSHConfigRemove(cmd *cobra.Command, args []string) error {
	all, _ := cmd.Flags().GetBool("all")
	switch {
	case all && len(args) == 0:
		return editSSHConfig(cmd, sshconfig.RemoveAll)
	case !all && len(args) == 1:
		return editSSHConfig(cmd, func(text string) (string, error) { return sshconfig.RemoveHost(text, args[0]) })
	}
	return style.NewOutput().Error("name the host to take out, or say --all").AsError()
}

func newHostsCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hosts [key] [host...]",
		Short: "Show or change the hosts keys are offered to",
		Long: "Show the hosts keys are offered to, or have the key with this fingerprint or comment offered to these only: names, " +
			"or patterns such as *.corp.example. --all has it offered to every host again, as keys are that have none.\n\n" +
			"A vault keeps them; otherwise they are [[agent.rules]] in the config, which comes first. " +
			"The agent goes by them for OpenSSH 8.9 and later, which says which host it is connecting to, and by what known_hosts calls that host. " +
			"For anything older, and for Git for Windows' ssh, write them into ssh config with 'sshush ssh-config sync'. " +
			"They only decide which keys are offered, and are no limit on what a key may be used for: see ssh-add -h for that.",
		Example: "sshush hosts\nsshush hosts work github.com '*.corp.example'\nsshush hosts work --all",
		RunE:    runHosts,
	}
	cmd.Flags().Bool("all", false, "offer the key to every host")
	return cmd
}

func runHosts(cmd *cobra.Command, args []string) error {
	s, cfg, list, err := allAgentKeys(cmd)
	if err != nil {
		return err
	}
	defer s.Close()
	all, _ := cmd.Flags().GetBool("all")
	if all && len(args) != 1 {
		return style.NewOutput().Error("--all takes a key, and no hosts").AsError()
	}
	if len(args) < 2 && !all {
		for _, k := range list {
			if len(args) == 1 && args[0] != k.Fingerprint() && args[0] != k.Comment {
				continue
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s  %s  %s\n", k.Fingerprint(), audit.Clean(k.Comment), hostsText(k.KeyHosts))
		}
		return nil
	}
	k, err := hostrules.Find(list, args[0])
	if err != nil {
		return plainError(err)
	}
	if err := hostrules.Set(s, *cfg, k, args[1:]); err != nil {
		if errors.Is(err, agent.ErrRefused) || errors.Is(err, agent.ErrVaultLocked) {
			return approvalError(err)
		}
		return plainError(err)
	}
	k.Hosts = args[1:]
	style.NewOutput().Success(k.Fingerprint() + "  " + hostsText(k.KeyHosts)).
		Info("For ssh before OpenSSH 8.9, 'sshush ssh-config sync' writes them into ssh config.").PrintErr()
	return nil
}

func hostsText(h agent.KeyHosts) string {
	if len(h.Hosts) == 0 {
		return "every host"
	}
	text := strings.Join(h.Hosts, " ")
	if h.FromConfig {
		text += "  (config)"
	}
	return text
}
