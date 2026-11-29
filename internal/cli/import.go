package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/keyimport"
	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/platform/wincng"
	sshushruntime "github.com/ollykeran/sshush/internal/runtime"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/vault"
	"github.com/spf13/cobra"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// Where 'sshush import' puts keys.
const (
	importToVault  = "vault"  // into the vault, with autoload
	importToFiles  = "files"  // OpenSSH key files in --dir
	importToConfig = "config" // a key file's path into [agent].key_paths, loaded now
)

type importOptions struct {
	to           string
	dir          string
	noPassphrase bool
}

func newImportCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "import",
		Short: "Import keys from the Windows ssh-agent, Pageant, or a .ppk file",
		Long: "Bring keys over from another agent.\n\n" +
			"  windows-agent  the keys the Windows OpenSSH agent service holds (often the only copy, if the file was deleted after ssh-add)\n" +
			"  pageant        the .ppk files PuTTY's saved sessions and a Pageant started at logon use\n" +
			"  ppk FILE...    PuTTY .ppk files\n" +
			"  fido-resident  the resident keys a security key remembers\n\n" +
			"--to vault stores the keys in the vault (the default when the agent is a vault). --to files writes OpenSSH key files " +
			"in --dir, encrypted with a new passphrase unless none is given. For .ppk files, --to config (the default in keys mode) " +
			"adds them to [agent].key_paths as they are, since the agent reads .ppk files, and loads them now.",
	}
	opts := &importOptions{}
	cmd.PersistentFlags().StringVar(&opts.to, "to", "", "where to put the keys: vault, files or (for .ppk files) config")
	cmd.PersistentFlags().StringVar(&opts.dir, "dir", "~/.ssh", "with --to files, the directory to write the key files in")
	cmd.PersistentFlags().BoolVar(&opts.noPassphrase, "no-passphrase", false, "with --to files, write the keys unencrypted without asking")
	_ = cmd.RegisterFlagCompletionFunc("to", cobra.FixedCompletions([]string{importToVault, importToFiles, importToConfig}, cobra.ShellCompDirectiveNoFileComp))

	cmd.AddCommand(&cobra.Command{
		Use:     "windows-agent",
		Short:   "Import the keys the Windows OpenSSH agent service holds",
		Example: "sshush import windows-agent\nsshush import windows-agent --to files --dir ~/.ssh",
		Long: "Read the keys the Windows ssh-agent service keeps in HKCU\\Software\\OpenSSH\\agent\\keys, decrypting them " +
			"with DPAPI as the current user, and import them. The service only lets Administrators read that key, " +
			"so run this from an elevated terminal, as the user who added the keys. Nothing in the store is changed.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runImportWindowsAgent(cmd, opts) },
	})
	cmd.AddCommand(newImportFIDOCommand(opts))
	cmd.AddCommand(&cobra.Command{
		Use:   "pageant",
		Short: "Import the .ppk files PuTTY and Pageant use",
		Long: "Pageant keeps no store of its own: it loads .ppk files. This finds the ones PuTTY's saved sessions name " +
			"(their private key file) and the ones a Pageant in the Startup folder or the Run key loads at logon, and imports them.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runImportPageant(cmd, opts) },
	})
	cmd.AddCommand(&cobra.Command{
		Use:     "ppk FILE...",
		Short:   "Import PuTTY .ppk key files",
		Example: "sshush import ppk ~/keys/work.ppk",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths := make([]string, len(args))
			for i, a := range args {
				paths[i] = utils.ExpandHomeDirectory(a)
			}
			return importKeyFiles(cmd, opts, paths)
		},
	})
	return cmd
}

// importTarget opens the agent, when it runs, and settles where keys go.
// allowConfig says whether --to config makes sense (key files, not keys
// from a store).
func importTarget(cmd *cobra.Command, opts *importOptions, allowConfig bool) (*agent.Session, string, error) {
	cfg := configFrom(cmd)
	var session *agent.Session
	isVault := false
	if cfg != nil {
		if socketPath, err := getSocketPath(cfg); err == nil {
			if s, err := agent.Open(socketPath); err == nil {
				session = s
				if b, err := s.Backend(); err == nil {
					isVault = b.Mode == "vault"
				}
			}
		}
	}
	to := opts.to
	if to == "" {
		switch {
		case isVault:
			to = importToVault
		case allowConfig && cfg != nil && cfg.AgentType == config.AgentTypeKeys:
			to = importToConfig
		default:
			to = importToFiles
		}
	}
	fail := func(msg string) (*agent.Session, string, error) {
		if session != nil {
			session.Close()
		}
		return nil, "", style.NewOutput().Error(msg).AsError()
	}
	switch to {
	case importToVault:
		if session == nil {
			return fail("--to vault needs the agent running with its vault; start it with 'sshush start'")
		}
		if !isVault {
			return fail("--to vault: the agent is not a vault; use --to files or set [agent].type = \"vault\"")
		}
	case importToFiles:
	case importToConfig:
		if !allowConfig {
			return fail("--to config is for key files; keys from a store go --to vault or --to files")
		}
	default:
		return fail(fmt.Sprintf("--to must be %q, %q or %q", importToVault, importToFiles, importToConfig))
	}
	return session, to, nil
}

// newFilePassphrase asks once for the passphrase to protect the files
// written --to files with.
func newFilePassphrase(opts *importOptions) ([]byte, error) {
	if opts.noPassphrase {
		return nil, nil
	}
	return ReadPassphraseWithConfirm("Passphrase for the new key files (empty for none):", "Same passphrase again:")
}

func runImportWindowsAgent(cmd *cobra.Command, opts *importOptions) error {
	if runtime.GOOS != "windows" {
		return style.NewOutput().Error("the Windows ssh-agent store exists only on Windows; run sshush.exe there").AsError()
	}
	stored, err := wincng.ReadStore(wincng.StorePath)
	if err != nil {
		return style.NewOutput().Error(err.Error()).AsError()
	}
	if len(stored) == 0 {
		style.NewOutput().Info("the Windows ssh-agent holds no keys for this user").Print()
		return nil
	}
	session, to, err := importTarget(cmd, opts, false)
	if err != nil {
		return err
	}
	if session != nil {
		defer session.Close()
	}
	var pass []byte
	if to == importToFiles {
		if pass, err = newFilePassphrase(opts); err != nil {
			return style.NewOutput().Error(describeKeyLoadError(err)).AsError()
		}
		defer ClearBytes(pass)
	}

	out := style.NewOutput()
	imported := 0
	for _, k := range stored {
		if k.Err != nil {
			out.Error(k.Err.Error())
			continue
		}
		comment := k.Comment
		if comment == "" {
			comment = "windows-agent"
		}
		var got keyimport.Imported
		if to == importToVault {
			got, err = keyimport.ToVault(session, k.PrivateKey, comment, "")
		} else {
			got, err = keyimport.ToFile(utils.ExpandHomeDirectory(opts.dir), k.PrivateKey, comment, pass)
		}
		if err != nil {
			out.Error(fmt.Sprintf("%s: %v", comment, err))
			continue
		}
		imported++
		out.Success(fmt.Sprintf("imported %s %s -> %s", got.Fingerprint, got.Comment, displayWhere(got.Where)))
	}
	if imported > 0 {
		out.Spacer()
		out.Info("The keys are still in the Windows ssh-agent's store. Once you have checked them in sshush, stop that service")
		out.Info("so nothing uses the store again (in an elevated PowerShell):")
		out.Info("  Stop-Service ssh-agent; Set-Service ssh-agent -StartupType Disabled")
		if to == importToFiles && len(pass) == 0 {
			out.Warn("the key files have no passphrase")
		}
	}
	out.Print()
	if imported < len(stored) {
		return style.NewOutput().Error(fmt.Sprintf("%d of %d keys not imported", len(stored)-imported, len(stored))).AsError()
	}
	return nil
}

func runImportPageant(cmd *cobra.Command, opts *importOptions) error {
	if runtime.GOOS != "windows" {
		return style.NewOutput().Error("PuTTY's settings are on Windows; run sshush.exe there, or use 'sshush import ppk FILE'").AsError()
	}
	found := wincng.FindPageantKeys()
	if len(found) == 0 {
		style.NewOutput().Info("no .ppk files found in PuTTY's saved sessions or a Pageant started at logon").
			Info("import one directly with 'sshush import ppk FILE'").Print()
		return nil
	}
	out := style.NewOutput().Info(fmt.Sprintf("found %d .ppk file(s):", len(found)))
	var paths []string
	for _, f := range found {
		line := fmt.Sprintf("  %s  (%s)", utils.DisplayPath(f.Path), f.From)
		if _, err := os.Stat(f.Path); err != nil {
			line += "  missing"
		} else {
			paths = append(paths, f.Path)
		}
		out.Add(line)
	}
	out.Print()
	if len(paths) == 0 {
		return style.NewOutput().Error("none of the files exist any more").AsError()
	}
	return importKeyFiles(cmd, opts, paths)
}

// importKeyFiles imports key files, .ppk or any other format sshush reads.
func importKeyFiles(cmd *cobra.Command, opts *importOptions, paths []string) error {
	session, to, err := importTarget(cmd, opts, true)
	if err != nil {
		return err
	}
	if session != nil {
		defer session.Close()
	}
	ask := keyPassphrasePrompt()
	var pass []byte
	if to == importToFiles {
		if pass, err = newFilePassphrase(opts); err != nil {
			return style.NewOutput().Error(describeKeyLoadError(err)).AsError()
		}
		defer ClearBytes(pass)
	}

	out := style.NewOutput()
	var forConfig []string
	failed := 0
	for _, path := range paths {
		if abs, err := filepath.Abs(path); err == nil {
			path = abs
		}
		var msg string
		switch to {
		case importToConfig:
			info, err := keys.ReadPublic(path)
			if err != nil {
				failed++
				out.Error(fmt.Sprintf("%s: %s", utils.DisplayPath(path), describeKeyLoadError(err)))
				continue
			}
			forConfig = append(forConfig, path)
			msg = fmt.Sprintf("added %s %s to key_paths", ssh.FingerprintSHA256(info.PublicKey), info.Comment)
		case importToVault:
			if err := vault.AddPrivateKeyFileWithPassphrase(session, path, true, ask); err != nil {
				failed++
				out.Error(fmt.Sprintf("%s: %s", utils.DisplayPath(path), describeKeyLoadError(err)))
				continue
			}
			msg = "imported " + utils.DisplayPath(path) + " into the vault"
		default:
			parsed, raw, _, err := keys.LoadWithPassphrase(path, ask)
			if err != nil {
				failed++
				out.Error(fmt.Sprintf("%s: %s", utils.DisplayPath(path), describeKeyLoadError(err)))
				continue
			}
			got, err := keyimport.ToFile(utils.ExpandHomeDirectory(opts.dir), raw, parsed.Comment, pass)
			if err != nil {
				failed++
				out.Error(fmt.Sprintf("%s: %v", utils.DisplayPath(path), err))
				continue
			}
			msg = fmt.Sprintf("imported %s %s -> %s", got.Fingerprint, got.Comment, displayWhere(got.Where))
		}
		out.Success(msg)
	}

	if len(forConfig) > 0 {
		if err := addToKeyPaths(cmd, forConfig); err != nil {
			out.Error("update config: " + err.Error())
			failed += len(forConfig)
		} else if session != nil {
			// Load them now too, so the user need not reload.
			for _, path := range forConfig {
				pub, comment, raw, err := agent.ParseKeyFromPathWithPassphrase(path, ask)
				if err == nil {
					agent.RegisterFilepath(ssh.FingerprintSHA256(pub), path)
					err = session.Add(sshagent.AddedKey{PrivateKey: raw, Comment: comment})
				}
				if err != nil {
					out.Warn(fmt.Sprintf("%s is in key_paths but not loaded now: %s", utils.DisplayPath(path), describeKeyLoadError(err)))
					if errors.Is(err, errPassphraseCancelled) {
						break
					}
				}
			}
		}
	}
	if to == importToFiles && len(pass) == 0 && failed < len(paths) {
		out.Warn("the key files have no passphrase")
	}
	out.Print()
	if failed > 0 {
		return style.NewOutput().Error(fmt.Sprintf("%d of %d files not imported", failed, len(paths))).AsError()
	}
	return nil
}

// addToKeyPaths adds paths to [agent].key_paths in the config file, editing
// only that line.
func addToKeyPaths(cmd *cobra.Command, paths []string) error {
	configPath, err := sshushruntime.ResolveConfigPath(cmd)
	if err != nil {
		return err
	}
	s, err := config.ReadCoreSettings(configPath)
	if err != nil {
		return err
	}
	home, _ := os.UserHomeDir()
	for _, p := range paths {
		written := p
		if home != "" {
			if rel, err := filepath.Rel(home, p); err == nil && !strings.HasPrefix(rel, "..") {
				written = "~/" + filepath.ToSlash(rel)
			}
		}
		if !slices.ContainsFunc(s.KeyPaths, func(k string) bool {
			return filepath.Clean(utils.ExpandHomeDirectory(k)) == filepath.Clean(p)
		}) {
			s.KeyPaths = append(s.KeyPaths, written)
		}
	}
	return config.WriteCoreSettingsToPath(configPath, s)
}

func displayWhere(where string) string {
	if where == "vault" || where == "agent" {
		return where
	}
	return utils.DisplayPath(where)
}
