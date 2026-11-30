package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/sshushd"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/vaultops"
	"github.com/spf13/cobra"
)

func newProfileCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "profile",
		Short: "Keep several vaults, such as one for work, and choose which the agent serves",
		Long: "A profile is a vault of its own. The agent serves one at a time; 'use' has it serve another, and locks the one before.\n\n" +
			"A profile with a socket_path also has an agent of its own, beside the main one, in shells where " + config.ProfileEnv +
			" names it: 'sshush start' there starts it.",
	}
	list := &cobra.Command{Use: "list", Short: "List the profiles", Args: cobra.NoArgs, RunE: runProfileList}
	use := &cobra.Command{
		Use:     "use <name>",
		Short:   "Have the agent serve a profile's vault",
		Long:    "Lock the vault the agent serves, and have it serve this profile's. '" + config.DefaultProfile + "' is the vault in [vault].",
		Example: "sshush profile use work\nsshush profile use default",
		Args:    cobra.ExactArgs(1),
		RunE:    runProfileUse,
	}
	add := &cobra.Command{
		Use:     "add <name>",
		Short:   "Add a profile to the config",
		Example: "sshush profile add work\nsshush profile add work --vault-path ~/work.vault.json --socket-path '\\\\.\\pipe\\sshush-work'",
		Args:    cobra.ExactArgs(1),
		RunE:    runProfileAdd,
	}
	add.Flags().String("vault-path", "", "the profile's vault (default: NAME.vault.json beside the config)")
	add.Flags().String("socket-path", "", "the endpoint of an agent of its own, for shells where "+config.ProfileEnv+" names it")
	cmd.AddCommand(list, use, add)
	return cmd
}

// isProfileCmd reports whether cmd is about the profiles, and so about the main
// agent whatever SSHUSH_PROFILE says.
func isProfileCmd(cmd *cobra.Command) bool {
	for c := cmd; c != nil; c = c.Parent() {
		if c.Name() == "profile" && c.Parent() == c.Root() {
			return true
		}
	}
	return false
}

func runProfileList(cmd *cobra.Command, _ []string) error {
	cfg := configFrom(cmd)
	if cfg == nil {
		return style.NewOutput().Error("config not loaded").AsError()
	}
	names := cfg.ProfileNames()
	if len(names) == 0 {
		style.NewOutput().Info("There are no profiles. 'sshush profile add' adds one.").PrintErr()
		return nil
	}
	active := cfg.ActiveProfile()
	for _, name := range names {
		mark := " "
		if name == active {
			mark = "*"
		}
		path, _ := cfg.ProfileVault(name)
		line := fmt.Sprintf("%s %-16s %s", mark, name, utils.DisplayPath(path))
		if !vaultops.VaultExists(path) {
			line += "  (no vault yet)"
		}
		if s := cfg.Profiles[name].SocketPath; s != "" {
			line += "  " + utils.DisplayPath(s)
		}
		fmt.Fprintln(cmd.OutOrStdout(), line)
	}
	return nil
}

func runProfileAdd(cmd *cobra.Command, args []string) error {
	cfg := configFrom(cmd)
	if cfg == nil || cfg.Path == "" {
		return style.NewOutput().Error("config not loaded").AsError()
	}
	name := args[0]
	var p config.Profile
	p.VaultPath, _ = cmd.Flags().GetString("vault-path")
	p.SocketPath, _ = cmd.Flags().GetString("socket-path")
	if p.VaultPath == "" {
		p.VaultPath = utils.ContractHomeDirectory(filepath.Join(cfg.Dir, name+".vault.json"))
	}
	if err := config.WriteProfile(cfg.Path, name, p); err != nil {
		return plainError(err)
	}
	out := style.NewOutput().Success("added the profile " + name)
	if !vaultops.VaultExists(p.VaultPath) {
		out.Info("Create its vault: sshush vault init --vault-path \"" + p.VaultPath + "\"")
	}
	out.Info("Have the agent serve it: sshush profile use " + name).PrintErr()
	return nil
}

func runProfileUse(cmd *cobra.Command, args []string) error {
	cfg := configFrom(cmd)
	if cfg == nil || cfg.Path == "" {
		return style.NewOutput().Error("config not loaded").AsError()
	}
	name := args[0]
	path, ok := cfg.ProfileVault(name)
	switch {
	case !ok:
		return style.NewOutput().Error("there is no profile " + name).Info("'sshush profile list' lists them.").AsError()
	case !cfg.IsVault():
		return style.NewOutput().Error("[agent].type is " + cfg.AgentType + ": the agent here serves no vault").
			Info("Profiles are for type = \"vault\".").AsError()
	case !vaultops.VaultExists(path):
		return style.NewOutput().Error("there is no vault at " + utils.DisplayPath(path)).
			Info("Create it: sshush vault init --vault-path \"" + path + "\"").AsError()
	}
	if err := config.WriteActiveProfile(cfg.Path, name); err != nil {
		return plainError(err)
	}
	next, err := config.LoadConfig(cfg.Path)
	if err != nil {
		return err
	}
	if err := stopServing(cfg.SocketPath); err != nil {
		return err
	}
	*cfg = next
	style.NewOutput().Success("the agent serves the profile " + name).PrintErr()
	return runStartDaemon(cmd)
}

// stopServing locks the vault the agent at socketPath serves, if one runs, and
// stops the agent.
func stopServing(socketPath string) error {
	if !sshushd.CheckAlreadyRunning(socketPath) {
		return nil
	}
	if s, err := agent.Open(socketPath); err == nil {
		_ = s.Lock(nil) // it may be locked already
		_ = s.Close()
	}
	if err := sshushd.StopDaemon(runtime.PidFilePath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return style.NewOutput().Error("could not stop the agent: " + err.Error()).AsError()
	}
	return nil
}
