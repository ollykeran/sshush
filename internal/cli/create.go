package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ollykeran/sshush/internal/editcomment"
	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/spf13/cobra"
	ssh "golang.org/x/crypto/ssh"
)

const (
	rsaBitsUsageHint   = "use 2048, 3072, or 4096 (default 4096; set with --bits / -b)"
	ecdsaBitsUsageHint = "use 256 (nistp256), 384 (nistp384), or 521 (nistp521); default is 256 if --bits / -b is omitted"
)

func newCreateCommand() *cobra.Command {
	var bits int
	var comment string
	var outputPath string
	var force bool
	var spec keys.Spec
	var pin, hello bool

	cmd := &cobra.Command{
		Use:     "create <rsa|ecdsa|ed25519|ed25519-sk|ecdsa-sk|ecdsa-tpm|rsa-tpm> [bits] -o <output-path>",
		Example: "sshush create rsa 2048 -o ~/.ssh/id_rsa",
		Short:   "Create a new SSH keypair",
		Long: "Create a new SSH keypair. The -sk types are made in a security key (FIDO2) and the -tpm types in this PC's TPM: " +
			"those keys cannot be copied off the device or backed up, and the private key file only says how to use them.",
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			b, err := effectiveBitsForCreate(cmd, args, bits)
			if err != nil {
				return err
			}
			if pin && hello {
				return style.NewOutput().Error("a key has either --pin or --hello").AsError()
			}
			switch {
			case pin:
				spec.Protect = hw.ProtectPIN
			case hello:
				spec.Protect = hw.ProtectHello
			}
			spec.Type, spec.Bits, spec.Comment = args[0], b, comment
			return runCreateSpec(spec, outputPath, force)
		},
	}

	cmd.Flags().IntVarP(&bits, "bits", "b", 4096, "key bits (rsa: 2048/3072/4096, ecdsa: 256/384/521); optional 2nd positional sets this unless -b is used")
	cmd.Flags().StringVarP(&comment, "comment", "C", keys.DefaultComment(), "Comment for the key pair")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "Private key output path (default ~/.ssh/id_<keytype>)")
	cmd.Flags().BoolVarP(&force, "force", "f", false, "Overwrite output file, if it exists")
	cmd.Flags().BoolVar(&spec.Resident, "resident", false, "security keys: have the security key itself remember the key, so it can be used from another PC ('sshush import fido-resident')")
	cmd.Flags().BoolVar(&spec.Verify, "verify-required", false, "security keys: require the security key's PIN, or a fingerprint, for each use")
	cmd.Flags().StringVar(&spec.Application, "application", "", "security keys: what the key is for, starting with \"ssh:\" (default \"ssh:\")")
	cmd.Flags().BoolVar(&pin, "pin", false, "TPM: choose a PIN, which Windows asks for at each use and the TPM checks")
	cmd.Flags().BoolVar(&hello, "hello", false, "TPM: have sshush ask Windows Hello at each use (another of your programs could use the key without)")

	return cmd
}

// effectiveBitsForCreate applies optional positional [bits] when present. If --bits / -b was
// explicitly set, the flag wins over the second argument. ed25519 must not take a bits argument.
// For ecdsa with one argument and no explicit -b, bits 0 means P256 (the shared flag default is for rsa).
func effectiveBitsForCreate(cmd *cobra.Command, args []string, flagBits int) (int, error) {
	if len(args) < 2 {
		kt := strings.ToLower(strings.TrimSpace(args[0]))
		if kt == "ecdsa" && !cmd.Flags().Changed("bits") {
			return 0, nil
		}
		return flagBits, nil
	}
	keyType := strings.ToLower(strings.TrimSpace(args[0]))
	switch keyType {
	case keys.TypeED25519SK, keys.TypeECDSASK, keys.TypeECDSATPM, keys.TypeRSATPM:
		return 0, style.NewOutput().
			Error("a key in hardware has no choice of size; remove the second argument").
			AsError()
	case "ed25519":
		return 0, style.NewOutput().
			Error("ed25519 has no key size; remove the second argument").
			Info("only rsa and ecdsa use a bits value (positional or --bits / -b)").
			AsError()
	case "rsa", "ecdsa":
		parsed, err := strconv.Atoi(strings.TrimSpace(args[1]))
		if err != nil {
			return 0, style.NewOutput().
				Error(fmt.Sprintf("invalid bits value %q", args[1])).
				Info("use an integer (e.g. 2048 for rsa, 256 for ecdsa)").
				AsError()
		}
		if cmd.Flags().Changed("bits") {
			return flagBits, nil
		}
		return parsed, nil
	default:
		return flagBits, nil
	}
}

func runCreate(keyType string, bits int, comment, outputPath string, force bool) error {
	return runCreateSpec(keys.Spec{Type: keyType, Bits: bits, Comment: comment}, outputPath, force)
}

func runCreateSpec(spec keys.Spec, outputPath string, force bool) error {
	spec.Type = strings.ToLower(strings.TrimSpace(spec.Type))
	keyType, bits, comment := spec.Type, spec.Bits, spec.Comment
	hardware := keys.IsHardwareType(keyType)
	if keyType != "ed25519" && keyType != "rsa" && keyType != "ecdsa" && !hardware {
		return style.NewOutput().Error("unsupported key type (use ed25519, rsa, ecdsa, ed25519-sk, ecdsa-sk, ecdsa-tpm or rsa-tpm)").AsError()
	}
	if err := spec.Check(); err != nil {
		return style.NewOutput().Error(err.Error()).AsError()
	}

	if err := editcomment.Validate(comment); err != nil {
		return style.NewOutput().Error(err.Error()).AsError()
	}

	if keyType == "rsa" {
		switch bits {
		case 0, 2048, 3072, 4096:
		default:
			return style.NewOutput().
				Error(fmt.Sprintf("unsupported rsa key size: %d", bits)).
				Info(rsaBitsUsageHint).
				AsError()
		}
	}

	if keyType == "ecdsa" {
		switch bits {
		case 0, 256, 384, 521:
		default:
			return style.NewOutput().
				Error(fmt.Sprintf("unsupported ecdsa curve size: %d", bits)).
				Info(ecdsaBitsUsageHint).
				AsError()
		}
	}

	if outputPath == "" {
		outputPath = "~/.ssh/" + keys.FileName(keyType)
	}
	outputPath = utils.ExpandHomeDirectory(outputPath)

	if !force {
		if _, err := os.Stat(outputPath); err == nil {
			return style.NewOutput().
				Error("output file already exists").
				Info("re-run with --force to overwrite").
				AsError()
		}
	}

	if keys.IsSKType(keyType) {
		style.NewOutput().Info("Follow Windows' prompt, and touch your security key.").PrintErr()
	}
	pubAuth, err := keys.CreatePair(spec, filepath.Dir(outputPath), filepath.Base(outputPath))
	if err != nil {
		out := style.NewOutput().Error(err.Error())
		switch {
		case keyType == "rsa" && strings.Contains(err.Error(), "unsupported rsa key size"):
			out.Info(rsaBitsUsageHint)
		case keyType == "ecdsa" && strings.Contains(err.Error(), "unsupported ecdsa curve size"):
			out.Info(ecdsaBitsUsageHint)
		}
		return out.AsError()
	}

	fp := ""
	if pub, _, _, _, err := ssh.ParseAuthorizedKey(pubAuth); err == nil {
		fp = ssh.FingerprintSHA256(pub)
	}

	out := style.NewOutput().
		Success("created keypair").
		Info("private: " + utils.DisplayPath(outputPath)).
		Info("public:  " + utils.DisplayPath(outputPath+".pub")).
		Info("type:    " + keyType)
	if fp != "" {
		out.Info(fmt.Sprintf("fingerprint: %s", fp))
	}
	if hardware {
		out.Warn(keys.BackupNote)
	}
	out.Print()
	return nil
}
