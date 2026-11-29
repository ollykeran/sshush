package cli

import (
	"os"

	"github.com/ollykeran/sshush/internal/bridge"
	"github.com/ollykeran/sshush/internal/quickunlock"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/vaultops"
	"github.com/spf13/cobra"
)

func newVaultHelloCommand() *cobra.Command {
	hello := &cobra.Command{
		Use:   "hello",
		Short: "Unlock the vault with Windows Hello",
		Long: "Have Windows Hello (face, fingerprint or PIN) unlock the vault on this PC, in place of its passphrase. The " +
			"passphrase always works too. Windows only.",
	}
	enable := &cobra.Command{
		Use:   "enable",
		Short: "Turn on unlocking with Windows Hello",
		Long: "Turn on unlocking the vault with Windows Hello, or on a PC where that is not set up, with a TPM key that has " +
			"a PIN of its own. Asks for the vault's passphrase, or with --use-recovery its recovery phrase. " +
			"With --at-sign-in nothing is asked: the agent unlocks the vault by itself when it starts, so every program you " +
			"run can use its keys, as with Windows' own ssh-agent.",
		Args: cobra.NoArgs,
		RunE: runVaultHelloEnable,
	}
	enable.Flags().Bool("tpm", false, "use a TPM key with a PIN, even where Windows Hello is set up")
	enable.Flags().Bool("at-sign-in", false, "unlock without asking, whenever you are signed in (less secure)")
	enable.Flags().Bool("use-recovery", false, "prove the change with the recovery phrase instead of the passphrase")
	enable.MarkFlagsMutuallyExclusive("tpm", "at-sign-in")
	hello.AddCommand(enable, &cobra.Command{
		Use:   "disable",
		Short: "Turn off unlocking with Windows Hello",
		Args:  cobra.NoArgs,
		RunE:  runVaultHelloDisable,
	}, &cobra.Command{
		Use:   "status",
		Short: "Say whether the vault unlocks with Windows Hello",
		Args:  cobra.NoArgs,
		RunE:  runVaultHelloStatus,
	})
	return hello
}

func runVaultHelloEnable(cmd *cobra.Command, _ []string) error {
	if w := relayedToWindows(cmd); w != nil {
		return w
	}
	e, err := vaultEnv(cmd)
	if err != nil {
		return err
	}
	if err := vaultops.RequireVaultAgent(e, "hello"); err != nil {
		return vaultError(err)
	}
	method := quickunlock.SignIn
	if atSignIn, _ := cmd.Flags().GetBool("at-sign-in"); !atSignIn {
		if method, err = vaultops.HelloMethod(e); err != nil {
			return vaultError(err)
		}
		if tpm, _ := cmd.Flags().GetBool("tpm"); tpm {
			method = quickunlock.TPM
		}
	}
	useRecovery, _ := cmd.Flags().GetBool("use-recovery")
	cred, err := readCredential(useRecovery)
	if err != nil {
		return err
	}
	defer ClearBytes(cred.Passphrase)
	if method.Asks() {
		style.NewOutput().Info("Windows asks you twice: to make the key, and to use it.").PrintErr()
	}
	if err := vaultops.EnableHello(e, cred, method); err != nil {
		return vaultError(err)
	}
	out := style.NewOutput()
	if method == quickunlock.SignIn {
		out.Success("The vault now unlocks by itself when the agent starts.").
			Warn("Every program you run can use its keys while you are signed in.")
	} else {
		out.Success("The vault now unlocks with " + method.String() + " ('sshush unlock --hello').")
	}
	out.PrintErr()
	return nil
}

func runVaultHelloDisable(cmd *cobra.Command, _ []string) error {
	if w := relayedToWindows(cmd); w != nil {
		return w
	}
	e, err := vaultEnv(cmd)
	if err != nil {
		return err
	}
	was, err := vaultops.DisableHello(e)
	if err != nil {
		return vaultError(err)
	}
	if !was {
		style.NewOutput().Info("It was not on.").PrintErr()
		return nil
	}
	style.NewOutput().Success("The vault now unlocks only with its passphrase or recovery phrase.").PrintErr()
	return nil
}

func runVaultHelloStatus(cmd *cobra.Command, _ []string) error {
	if w := relayedToWindows(cmd); w != nil {
		return w
	}
	e, err := vaultEnv(cmd)
	if err != nil {
		return err
	}
	out := style.NewOutput()
	switch s := vaultops.Hello(e); {
	case s.Err != nil:
		out.Warn("On, but it cannot be read: " + s.Err.Error())
	case s.Method == "":
		out.Info("Off: the vault unlocks only with its passphrase or recovery phrase.")
		if m, err := vaultops.HelloMethod(e); err != nil {
			out.Info("Not available here: " + err.Error())
		} else {
			out.Info("Available here: " + m.String())
		}
	case s.Stale:
		out.Warn("On (" + s.Method.String() + "), but set up before the vault's passphrase was changed, or for another vault.").
			Info("Set it up again with 'sshush vault hello enable'.")
	default:
		out.Success("On: " + s.Method.String())
	}
	out.PrintTo(os.Stdout)
	return nil
}

// runUnlockHello is 'sshush unlock --hello'. Inside WSL, where the agent is
// the one on Windows, the sshush.exe there does it: only a Windows program can
// have Windows ask.
func runUnlockHello(cmd *cobra.Command) error {
	if cfg := configFrom(cmd); cfg != nil && cfg.RelaysToWindows() {
		w, err := bridge.Find(cfg.WindowsSSHush)
		if err != nil {
			return style.NewOutput().Error(err.Error()).AsError()
		}
		if err := w.UnlockHello(cmd.Context(), os.Stderr); err != nil {
			return style.NewOutput().Error(err.Error()).AsError()
		}
		return nil
	}
	e, err := vaultEnv(cmd)
	if err != nil {
		return err
	}
	err = vaultops.UnlockHello(e)
	if vaultops.CodeOf(err) == vaultops.CodeNotLocked {
		style.NewOutput().Info("Vault is already unlocked.").PrintErr()
		return nil
	}
	if err != nil {
		return vaultError(err)
	}
	style.NewOutput().Success("Vault unlocked.").PrintErr()
	return nil
}

// relayedToWindows refuses inside WSL what is set up on Windows. It is nil
// anywhere else.
func relayedToWindows(cmd *cobra.Command) error {
	if cfg := configFrom(cmd); cfg != nil && cfg.RelaysToWindows() {
		return style.NewOutput().
			Error("the vault is on Windows, and so is Windows Hello").
			Info("Run 'sshush vault hello' in PowerShell; 'sshush unlock --hello' works here too.").
			AsError()
	}
	return nil
}
