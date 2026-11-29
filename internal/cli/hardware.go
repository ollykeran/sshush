package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/platform"
	sshushruntime "github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/spf13/cobra"
	ssh "golang.org/x/crypto/ssh"
)

func newHardwareCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hardware",
		Short: "Show the devices that can hold keys, and the smartcards there are",
		Long: "Show whether this PC can use security keys (FIDO2), its TPM and smartcards, and list the smartcards' certificates " +
			"with the public keys to put on servers. Make keys in hardware with 'sshush create'.",
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return runHardware() },
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "cards <on|off>",
		Short: "Offer the keys of every smartcard, or none",
		Long: "Have the agent offer the key of every smartcard certificate Windows knows, or stop. It changes [[hardware]] in config.toml; " +
			"to offer only some, name them there by thumbprint. The agent applies it when it is next started.",
		Args:      cobra.ExactArgs(1),
		ValidArgs: []string{"on", "off"},
		RunE:      runHardwareCards,
	})
	del := &cobra.Command{
		Use:   "delete <file>",
		Short: "Delete a key from the TPM for good",
		Long: "Delete the key that a .tpmref file stands for from the TPM, and the file. Nothing can bring it back. " +
			"Removing a key from the agent, or only deleting the file, leaves it in the TPM.",
		Args: cobra.ExactArgs(1),
		RunE: runHardwareDelete,
	}
	del.Flags().BoolP("yes", "y", false, "do not ask first")
	cmd.AddCommand(del)
	return cmd
}

func runHardware() error {
	out := style.NewOutput()
	for _, d := range []struct{ kind, name string }{{hw.KindFIDO, "Security keys"}, {hw.KindTPM, "TPM"}, {hw.KindCard, "Smartcards"}} {
		if err := hw.Available(d.kind); err != nil {
			out.Warn(d.name + ": " + err.Error())
			continue
		}
		out.Success(d.name + ": available")
	}
	if hw.Available(hw.KindCard) == nil {
		list, err := hw.ListCards()
		if err != nil {
			out.Warn("could not list the smartcards: " + err.Error())
		}
		for _, k := range list {
			out.Spacer()
			out.Info(audit.Clean(k.Comment))
			out.Add("    Thumbprint: " + k.Thumbprint)
			out.Add("    " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.Public))))
		}
	}
	out.Print()
	return nil
}

func runHardwareCards(cmd *cobra.Command, args []string) error {
	if args[0] != "on" && args[0] != "off" {
		return style.NewOutput().Error("say on or off").AsError()
	}
	path, err := sshushruntime.ResolveConfigPath(cmd)
	if err != nil {
		return err
	}
	s, err := config.ReadCoreSettings(path)
	if err != nil {
		return style.NewOutput().Error(err.Error()).AsError()
	}
	s.Cards = args[0] == "on"
	if err := config.WriteCoreSettingsToPath(path, s); err != nil {
		return style.NewOutput().Error(err.Error()).AsError()
	}
	out := style.NewOutput().Success("smartcards' keys are " + map[bool]string{true: "offered", false: "not offered"}[s.Cards])
	out.Info("restart the agent to apply it: sshush stop, then sshush start")
	out.Print()
	return nil
}

func runHardwareDelete(cmd *cobra.Command, args []string) error {
	path := utils.ExpandHomeDirectory(args[0])
	parsed, raw, _, err := keys.LoadKeyMaterial(path)
	if err != nil {
		return style.NewOutput().Error(describeKeyLoadError(err)).AsError()
	}
	k, ok := raw.(*hw.Key)
	if !ok || k.Kind != hw.KindTPM {
		return style.NewOutput().Error(utils.DisplayPath(path) + " does not stand for a key in the TPM").AsError()
	}
	if yes, _ := cmd.Flags().GetBool("yes"); !yes {
		fmt.Fprintf(os.Stderr, "Delete %s from the TPM for good? Servers that know only this key will not let you in. [y/N] ", audit.Clean(parsed.Comment))
		var answer string
		_, _ = fmt.Fscanln(cmd.InOrStdin(), &answer)
		if a := strings.ToLower(answer); a != "y" && a != "yes" {
			return style.NewOutput().Error("not deleted").AsError()
		}
	}
	if err := k.Delete(); err != nil {
		return style.NewOutput().Error("delete the key: " + err.Error()).AsError()
	}
	out := style.NewOutput().Success("deleted the key from the TPM")
	for _, p := range []string{path, path + ".pub"} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			out.Warn(err.Error())
		}
	}
	out.Print()
	return nil
}

// sshKeygenResident has ssh-keygen write the key files of a security key's
// resident keys in dir. Windows gives programs no way to list them, but
// ssh-keygen, which is run as administrator for it, talks to the device itself.
var sshKeygenResident = func(dir string) error {
	if runtime.GOOS == "windows" && !platform.IsElevated() {
		return fmt.Errorf("Windows lets only an administrator read resident keys: run this in a terminal opened with \"Run as administrator\"") //nolint:staticcheck // a name
	}
	exe, err := exec.LookPath("ssh-keygen")
	if err != nil {
		return fmt.Errorf("ssh-keygen was not found: %w", err)
	}
	c := exec.Command(exe, "-K", "-N", "")
	c.Dir, c.Stdin, c.Stdout, c.Stderr = dir, os.Stdin, os.Stderr, os.Stderr
	return c.Run()
}

func newImportFIDOCommand(opts *importOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "fido-resident",
		Short: "Import the resident keys a security key remembers",
		Long: "Read the resident SSH keys of the security key that is plugged in, with 'ssh-keygen -K', and import them. " +
			"On Windows that takes an administrator's terminal. Without --to vault, key files are written in --dir.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runImportFIDO(cmd, opts) },
	}
}

func runImportFIDO(cmd *cobra.Command, opts *importOptions) error {
	dir, err := os.MkdirTemp("", "sshush-fido-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := sshKeygenResident(dir); err != nil {
		return style.NewOutput().Error("read the resident keys: " + err.Error()).AsError()
	}
	names, _ := filepath.Glob(filepath.Join(dir, "id_*"))
	var paths []string
	for _, n := range names {
		if filepath.Ext(n) != ".pub" {
			paths = append(paths, n)
		}
	}
	if len(paths) == 0 {
		return style.NewOutput().Error("the security key has no resident SSH keys").AsError()
	}
	o := *opts
	if o.to == importToConfig {
		return style.NewOutput().Error("--to config needs files that stay; use --to files, then sshush add").AsError()
	}
	// Into the vault where there is one; into files otherwise. Never by path.
	session, to, err := importTarget(cmd, &o, false)
	if err != nil {
		return err
	}
	if session != nil {
		session.Close()
	}
	o.to = to
	return importKeyFiles(cmd, &o, paths)
}
