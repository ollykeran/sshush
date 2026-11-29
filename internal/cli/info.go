package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/info"
	"github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/spf13/cobra"
)

func newInfoCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "info",
		Short:   "Show what sshush is doing, and where everything is",
		Example: "sshush info\nsshush info --diagnostics",
		Long: "Show the version, where the config, vault and log are, and of the running agent how it can be reached, " +
			"for how long it has run, and how much it has signed.\n\n" +
			"With --diagnostics, print that and what doctor finds as JSON, for a bug report. Your home directory is " +
			"shortened to ~ in it. Nothing is sent anywhere; look it over before you post it.",
		Args: argsNoneOrHelp,
		RunE: runInfo,
	}
	cmd.Flags().Bool("diagnostics", false, "print JSON for a bug report")
	return cmd
}

func runInfo(cmd *cobra.Command, _ []string) error {
	cfg := configFrom(cmd)
	if cfg == nil {
		return style.NewOutput().Error("config not loaded").AsError()
	}
	socketPath, err := getSocketPath(cfg)
	if err != nil {
		return fmt.Errorf("cli: get socket path: %w", err)
	}
	configPath, _ := runtime.ResolveConfigPath(cmd)
	i := info.Gather(*cfg, configPath, socketPath)
	if diagnostics, _ := cmd.Flags().GetBool("diagnostics"); diagnostics {
		// Nothing that uses a key or the network.
		o := doctor.Options{System: doctor.Local(configPath), Config: *cfg, SocketPath: socketPath, ProcessEnv: true, Background: true}
		text, err := info.Diagnostics(i, doctor.Run(context.Background(), o), o.System.Home())
		if err != nil {
			return err
		}
		fmt.Fprintln(cmd.OutOrStdout(), text)
		return nil
	}
	fmt.Fprintln(cmd.OutOrStdout(), info.Text(i.Rows(time.Now()), "\n"))
	return nil
}
