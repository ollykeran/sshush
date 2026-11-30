package cli

import (
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/ppk"
	"github.com/ollykeran/sshush/internal/secfile"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/spf13/cobra"
	ssh "golang.org/x/crypto/ssh"
)

// Formats 'sshush export --format' writes.
const (
	exportPub     = "pub"
	exportOpenSSH = "openssh"
	exportPPK     = "ppk"
)

func newExportCommand() *cobra.Command {
	var (
		outputPath   string
		format       string
		noPassphrase bool
	)

	cmd := &cobra.Command{
		Use:   "export <private-key-filepath>",
		Short: "Export a key's public key, or the key itself as OpenSSH or PuTTY .ppk",
		Example: "sshush export ~/.ssh/id_ed25519 --output ~/.ssh/id_ed25519.pub\n" +
			"sshush export ~/.ssh/id_ed25519 --format ppk --output ~/id_ed25519.ppk\n" +
			"sshush export ~/putty.ppk --format openssh --output ~/.ssh/id_putty",
		Long: "Export from a private key file in any format sshush reads (OpenSSH, PEM, PKCS#8, PuTTY .ppk), " +
			"asking for its passphrase if it has one.\n\n" +
			"--format pub (the default) writes the OpenSSH public key. --format openssh and --format ppk " +
			"write the private key, in OpenSSH format or as a PuTTY version 3 .ppk, to --output, which they require; " +
			"they ask for a passphrase to protect the new file with (leave it empty, or pass --no-passphrase, for none). " +
			"An existing file is never overwritten.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			switch format {
			case exportPub:
				return runExport(args[0], outputPath)
			case exportOpenSSH, exportPPK:
				return runExportPrivate(args[0], outputPath, format, noPassphrase)
			}
			return style.NewOutput().Error(fmt.Sprintf("--format must be %q, %q or %q", exportPub, exportOpenSSH, exportPPK)).AsError()
		},
	}

	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "write to this file (default for --format pub: stdout)")
	cmd.Flags().StringVar(&format, "format", exportPub, "what to write: pub, openssh or ppk")
	cmd.Flags().BoolVar(&noPassphrase, "no-passphrase", false, "with --format openssh or ppk, write the key unencrypted without asking")
	_ = cmd.RegisterFlagCompletionFunc("format", cobra.FixedCompletions([]string{exportPub, exportOpenSSH, exportPPK}, cobra.ShellCompDirectiveNoFileComp))

	return cmd
}

func runExport(privateKeyPath, outputPath string) error {
	privateKeyPath = utils.ExpandHomeDirectory(privateKeyPath)
	if _, err := os.Stat(privateKeyPath); err != nil {
		return style.NewOutput().Error(fmt.Sprintf("key file not found: %s", utils.DisplayPath(privateKeyPath))).AsError()
	}
	// The public key needs no passphrase when the file carries it in the
	// clear (OpenSSH, PPK) or a .pub sits beside it; only then is one asked for.
	var (
		pub     ssh.PublicKey
		comment string
	)
	if info, err := keys.ReadPublic(privateKeyPath); err == nil {
		pub, comment = info.PublicKey, info.Comment
	} else if errors.Is(err, keys.ErrNoPublicKey) {
		parsed, _, signer, err := keys.LoadWithPassphrase(privateKeyPath, keyPassphrasePrompt())
		if err != nil {
			return style.NewOutput().Error(describeKeyLoadError(err)).AsError()
		}
		pub, comment = signer.PublicKey(), parsed.Comment
	} else {
		return style.NewOutput().Error(err.Error()).AsError()
	}

	pubKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if c := strings.TrimSpace(comment); c != "" {
		pubKey += " " + c
	}
	pubKey += "\n"

	if strings.TrimSpace(outputPath) == "" {
		fmt.Fprint(os.Stdout, pubKey)
		return nil
	}

	outputPath = utils.ExpandHomeDirectory(outputPath)
	if err := os.WriteFile(outputPath, []byte(pubKey), 0o644); err != nil {
		return style.NewOutput().Error(fmt.Sprintf("write public key: %v", err)).AsError()
	}

	style.NewOutput().
		Success("exported public key").
		Info("output: " + utils.DisplayPath(outputPath)).
		Info("fingerprint: " + ssh.FingerprintSHA256(pub)).
		Print()
	return nil
}

// runExportPrivate writes the key at privateKeyPath to outputPath as an
// OpenSSH key or a PPK file, encrypted with a new passphrase unless the user
// gives none.
func runExportPrivate(privateKeyPath, outputPath, format string, noPassphrase bool) error {
	if strings.TrimSpace(outputPath) == "" {
		return style.NewOutput().Error("--output is required with --format " + format + ": a private key is not written to the terminal").AsError()
	}
	privateKeyPath = utils.ExpandHomeDirectory(privateKeyPath)
	outputPath = utils.ExpandHomeDirectory(outputPath)
	if _, err := os.Stat(outputPath); err == nil {
		return style.NewOutput().Error(utils.DisplayPath(outputPath) + " already exists; choose another --output").AsError()
	}
	parsed, raw, signer, err := keys.LoadWithPassphrase(privateKeyPath, keyPassphrasePrompt())
	if err != nil {
		return style.NewOutput().Error(describeKeyLoadError(err)).AsError()
	}

	var newPass []byte
	if !noPassphrase {
		newPass, err = ReadPassphraseWithConfirm(
			"New passphrase for "+utils.DisplayPath(outputPath)+" (empty for none):",
			"Same passphrase again:")
		if err != nil {
			return style.NewOutput().Error(describeKeyLoadError(err)).AsError()
		}
		defer ClearBytes(newPass)
	}

	var data []byte
	switch format {
	case exportPPK:
		data, err = ppk.Marshal(raw, parsed.Comment, newPass)
	default:
		var block *pem.Block
		if len(newPass) > 0 {
			block, err = hw.MarshalPrivateKeyWithPassphrase(raw, parsed.Comment, newPass)
		} else {
			block, err = hw.MarshalPrivateKey(raw, parsed.Comment)
		}
		if err == nil {
			data = pem.EncodeToMemory(block)
			clear(block.Bytes)
		}
	}
	if err != nil {
		return style.NewOutput().Error("encode key: " + err.Error()).AsError()
	}
	defer clear(data)
	if err := secfile.WriteNewFile(outputPath, data); err != nil {
		return style.NewOutput().Error(fmt.Sprintf("write %s: %v", utils.DisplayPath(outputPath), err)).AsError()
	}

	out := style.NewOutput().
		Success("exported private key as " + format).
		Info("output: " + utils.DisplayPath(outputPath)).
		Info("fingerprint: " + ssh.FingerprintSHA256(signer.PublicKey()))
	if len(newPass) == 0 {
		out.Warn("the exported key has no passphrase")
	}
	out.Print()
	return nil
}
