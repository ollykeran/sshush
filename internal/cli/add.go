package cli

import (
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/hw"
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
		Example: "sshush add ~/.ssh/id_ed25519 ~/.ssh/id_rsa\nsshush add --cert ~/.ssh/id_ed25519-cert.pub",
		Short:   "Add key(s) to the running agent",
		Long: "Add private key file(s) to sshushd by filepath: OpenSSH, PEM, PKCS#8 or PuTTY .ppk. " +
			"A key protected by a passphrase is decrypted here, after asking for it; the agent only receives the decrypted key. " +
			"When the agent is a vault, keys are stored with autoload on by default so they load after daemon restart; " +
			"use --no-autoload to keep the key only for this session. " +
			"The certificate beside a key file (<key>-cert.pub) is added with it. " +
			"--cert attaches a certificate from anywhere; with no key path, to the key the agent already has, replacing one from the same CA.",
		RunE: runAdd,
	}
	cmd.Flags().Bool("no-autoload", false, "when the agent is a vault, add the key without autoload (session-only until restart)")
	cmd.Flags().BoolP("confirm", "C", false, "ask before every use of the key, as ssh-add -c does")
	cmd.Flags().StringP("lifetime", "t", "", "forget the key after this long, as ssh-add -t does: seconds, or 30m, 8h, 1w2d; a vault that does not already hold it deletes it then")
	cmd.Flags().String("cert", "", "certificate file to attach to its key")
	cmd.Flags().Bool("persist-constraints", false, "have the vault keep the destinations 'ssh-add -h' constrained the key to; without it they last until the agent restarts")
	return cmd
}

func runAdd(cmd *cobra.Command, args []string) error {
	cfg := configFrom(cmd)
	if cfg == nil {
		return style.NewOutput().Error("config not loaded").AsError()
	}
	paths := args
	certPath, _ := cmd.Flags().GetString("cert")
	var cert *ssh.Certificate
	if certPath != "" {
		var err error
		if cert, err = agent.ReadCertificate(utils.ExpandHomeDirectory(certPath)); err != nil {
			return style.NewOutput().Error("certificate: " + err.Error()).AsError()
		}
		if err := agent.CheckCertificate(cert, cert.Key); err != nil {
			return style.NewOutput().Error("certificate: " + err.Error()).AsError()
		}
	}
	persist, _ := cmd.Flags().GetBool("persist-constraints")
	if len(paths) == 0 && (cert == nil || persist) {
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
	added := map[string]sshagent.AddedKey{}
	for _, arg := range paths {
		path := utils.ExpandHomeDirectory(arg)
		if _, err := os.Stat(path); err != nil {
			resolved, resolveErr := resolveKeyPathByComment(arg, cfg)
			if resolveErr != nil {
				return resolveErr
			}
			path = utils.ExpandHomeDirectory(resolved)
		}
		if persist {
			if err := persistConstraints(session, path); err != nil {
				return err
			}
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
			if cert == nil {
				if _, err := session.AttachCertificateBeside(path); err != nil {
					out.Warn("certificate not added: " + describeCertError(err))
				}
			}
			continue
		}
		pub, comment, raw, err := agent.ParseKeyFromPathWithPassphrase(path, ask)
		if err != nil {
			return style.NewOutput().Error(utils.DisplayPath(path) + ": " + describeKeyLoadError(err)).AsError()
		}
		agent.RegisterFilepath(ssh.FingerprintSHA256(pub), path)
		key := sshagent.AddedKey{PrivateKey: raw, Comment: comment, ConfirmBeforeUse: confirm, LifetimeSecs: lifetime}
		if err := session.Add(key); err != nil {
			if errors.Is(err, agent.ErrNoDevice) {
				return style.NewOutput().Error("failed to add key: the computer the agent runs on cannot use a key in this kind of hardware").AsError()
			}
			return style.NewOutput().Error("failed to add key to socket").AsError()
		}
		added[ssh.FingerprintSHA256(pub)] = key
		if cert == nil {
			beside, err := agent.CertificateBeside(path, pub)
			if beside != nil {
				err = session.AddCertificate(key, beside)
			}
			if err != nil {
				out.Warn("certificate not added: " + describeCertError(err))
			}
		}
		if noAutoload {
			out.Warn("--no-autoload has no effect (agent is not a vault)")
		}
	}
	if cert != nil {
		key, ours := added[agent.KeyFingerprint(cert)]
		err := error(nil)
		if ours {
			err = session.AddCertificate(key, cert)
		} else {
			err = session.SetCertificate(cert)
		}
		if err != nil {
			return out.Error("certificate not added: " + describeCertError(err)).AsError()
		}
	}
	out.PrintErr()
	after, _ := session.List()
	printKeysDiff(agentKeysToEntries(before), agentKeysToEntries(after)).Print()
	return nil
}

// persistConstraints has the vault keep what the key at path is constrained to.
func persistConstraints(session *agent.Session, path string) error {
	info, err := keys.ReadPublic(path)
	if err != nil {
		return style.NewOutput().Error(utils.DisplayPath(path) + ": " + describeKeyLoadError(err)).AsError()
	}
	err = session.PersistConstraints(ssh.FingerprintSHA256(info.PublicKey))
	switch {
	case err == nil:
		return nil
	case errors.Is(err, agent.ErrIdentityNotFound):
		return style.NewOutput().Error("the key has no destination constraints to keep").
			Info("Constrain it first: ssh-add -h HOST " + utils.DisplayPath(path)).AsError()
	case errors.Is(err, agent.ErrOpUnknown), errors.Is(err, agent.ErrOpUnsupported):
		return style.NewOutput().Error("only an unlocked sshush vault can keep a key's constraints").AsError()
	case errors.Is(err, agent.ErrVaultLocked):
		return style.NewOutput().Error("vault is locked; unlock first with 'sshush unlock' or 'sshush vault unlock-recovery'").AsError()
	}
	return style.NewOutput().Error("keep the key's constraints: " + err.Error()).AsError()
}

// describeCertError says why a certificate was not attached.
func describeCertError(err error) string {
	switch {
	case errors.Is(err, agent.ErrIdentityNotFound):
		return "the agent does not have its key; add the key as well"
	case errors.Is(err, agent.ErrOpUnknown), errors.Is(err, agent.ErrOpUnsupported):
		return "the running agent cannot attach certificates (restart sshushd if it is older, or give the key file as well)"
	case errors.Is(err, agent.ErrRefused):
		return "the agent takes certificates only from sshush on its own machine"
	case errors.Is(err, agent.ErrVaultLocked):
		return "the vault is locked"
	}
	return err.Error()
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
		block, err := hw.MarshalPrivateKey(raw, comment)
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
