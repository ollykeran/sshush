package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/hostrules"
	"github.com/ollykeran/sshush/internal/hygiene"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/vault"
	"github.com/ollykeran/sshush/internal/vaultops"
	"github.com/spf13/cobra"
)

// The commands that change what is kept of a key. They are 'sshush vault's, and
// serve an agent of key files as well, which keeps it in keys-meta.json.

func newVaultTagCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "tag <key> [tag...]",
		Short:   "Show or change a key's tags",
		Long:    "Show a key's tags, add the ones named, or with --remove take them off. --clear takes all off.",
		Example: "sshush vault tag work corp laptop\nsshush vault tag work --remove laptop\nsshush vault tag work",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			remove, _ := cmd.Flags().GetBool("remove")
			clearAll, _ := cmd.Flags().GetBool("clear")
			if clearAll && len(args) > 1 || remove && len(args) == 1 {
				return plainError(errors.New("--clear takes no tags, and --remove needs some"))
			}
			return withMeta(cmd, args[0], func(s *agent.Session, k hostrules.Key, m agent.KeyMeta) error {
				tags := slices.Clone(m.Tags)
				switch {
				case clearAll:
					tags = []string{}
				case remove:
					tags = slices.DeleteFunc(tags, func(t string) bool { return slices.Contains(args[1:], t) })
				case len(args) == 1:
					fmt.Fprintln(cmd.OutOrStdout(), strings.Join(tags, "\n"))
					return nil
				default:
					tags = append(tags, args[1:]...)
				}
				if tags == nil {
					tags = []string{}
				}
				return saveMeta(s, k, agent.KeyMetaEdit{Tags: &tags}, "tags changed")
			})
		},
	}
	cmd.Flags().Bool("remove", false, "take the tags off")
	cmd.Flags().Bool("clear", false, "take every tag off")
	return cmd
}

func newVaultNoteCommand() *cobra.Command {
	return &cobra.Command{
		Use:     "note <key> [text...]",
		Short:   "Show or change the notes on a key",
		Long:    "Show the notes on a key, or write them anew. An empty text takes them off. They are kept unencrypted: write no secrets in them.",
		Example: "sshush vault note work 'the build server, ask Ann'\nsshush vault note work ''",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withMeta(cmd, args[0], func(s *agent.Session, k hostrules.Key, m agent.KeyMeta) error {
				if len(args) == 1 {
					for l := range strings.Lines(m.Notes) {
						fmt.Fprintln(cmd.OutOrStdout(), audit.Clean(strings.TrimRight(l, "\n")))
					}
					return nil
				}
				text := strings.Join(args[1:], " ")
				return saveMeta(s, k, agent.KeyMetaEdit{Notes: &text}, "notes changed")
			})
		},
	}
}

func newVaultExpiresCommand() *cobra.Command {
	return &cobra.Command{
		Use:     "expires <key> [date|never]",
		Short:   "Show or set the date to be reminded to replace a key on",
		Long:    "Show the date to be reminded to replace a key on, or set it. Nothing happens to the key then: 'sshush audit' and the tray say so.",
		Example: "sshush vault expires work 2027-06-30\nsshush vault expires work never",
		Args:    cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withMeta(cmd, args[0], func(s *agent.Session, k hostrules.Key, m agent.KeyMeta) error {
				if len(args) == 1 {
					date := m.ExpiresOn
					if date == "" {
						date = "never"
					}
					fmt.Fprintln(cmd.OutOrStdout(), date)
					return nil
				}
				date := args[1]
				if date == "never" {
					date = ""
				}
				return saveMeta(s, k, agent.KeyMetaEdit{ExpiresOn: &date}, "reminder changed")
			})
		},
	}
}

func newVaultNotifyCommand() *cobra.Command {
	return &cobra.Command{
		Use:     "notify (on|off) <key>",
		Short:   "Mark a key to notify of when it is used",
		Long:    "Mark a key to notify of when it is used, or take the mark off. The tray notifies, when that is turned on in its Activity tab.",
		Example: "sshush vault notify on work",
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			on, err := parseAutoloadOnOff(args[0])
			if err != nil {
				return style.NewOutput().Error(err.Error()).AsError()
			}
			return withMeta(cmd, args[1], func(s *agent.Session, k hostrules.Key, _ agent.KeyMeta) error {
				return saveMeta(s, k, agent.KeyMetaEdit{Notify: &on}, "notify "+args[0])
			})
		},
	}
}

// withMeta runs do with the key name names and its details.
func withMeta(cmd *cobra.Command, name string, do func(*agent.Session, hostrules.Key, agent.KeyMeta) error) error {
	s, _, list, err := allAgentKeys(cmd)
	if err != nil {
		return err
	}
	defer s.Close()
	k, err := hostrules.Find(list, name)
	if err != nil {
		return plainError(err)
	}
	all, err := s.KeyMeta()
	if err != nil {
		return metaError(err)
	}
	return do(s, k, all[k.Fingerprint()])
}

func saveMeta(s *agent.Session, k hostrules.Key, e agent.KeyMetaEdit, did string) error {
	if err := s.EditKeyMeta(k.Fingerprint(), e); err != nil {
		return metaError(err)
	}
	style.NewOutput().Success(did + ": " + audit.Clean(k.Comment)).PrintErr()
	return nil
}

func metaError(err error) error {
	if errors.Is(err, agent.ErrOpUnknown) || errors.Is(err, agent.ErrOpUnsupported) {
		return style.NewOutput().Error("this agent keeps no details of its keys").
			Info("If it is an sshushd from before this version, restart it with 'sshush reload'.").AsError()
	}
	if errors.Is(err, agent.ErrOtherVault) {
		return vaultError(&vaultops.OpError{Msg: "the vault file is under another passphrase now, so it was not written",
			Hint: "The passphrase was changed on another PC. Lock the vault, and unlock it with the new one."})
	}
	return plainError(err)
}

func newVaultMergeCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "merge [file...]",
		Short: "Merge another PC's copy of the vault into it",
		Long: "Merge copies of the vault that a sync program could not, such as vault-PCNAME.json or 'vault (1).json': those named, or those beside the vault. " +
			"Every key in either is kept, as it was changed last, less those that were removed. " +
			"A copy under another passphrase is refused. Each copy that is merged is renamed.",
		Example: "sshush vault merge\nsshush vault merge ~/OneDrive/vault-LAPTOP.json",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg := configFrom(cmd)
			if cfg == nil {
				return style.NewOutput().Error("config not loaded").AsError()
			}
			env, err := vaultEnv(cmd)
			if err != nil {
				return err
			}
			paths := args
			if len(paths) == 0 {
				if cfg.VaultPath == "" {
					return plainError(errors.New("name the file to merge: the config names no vault to look beside"))
				}
				same, others := vaultops.Conflicts(vault.ResolveToFile(cfg.VaultPath))
				for _, p := range others {
					style.NewOutput().Warn(utils.DisplayPath(p) + " is under another passphrase, and is left alone").PrintErr()
				}
				if paths = same; len(paths) == 0 {
					style.NewOutput().Info("there is nothing to merge").PrintErr()
					return nil
				}
			}
			for _, p := range paths {
				moved, err := vaultops.Merge(env, utils.ExpandHomeDirectory(p))
				if err != nil {
					return vaultError(err)
				}
				style.NewOutput().Success("merged " + utils.DisplayPath(p)).Info("It is " + utils.DisplayPath(moved) + " now.").PrintErr()
			}
			return nil
		},
	}
	return cmd
}

// metaLines is a key's details for 'sshush list -v'.
func metaLines(all map[string]agent.KeyMeta, fp string) []string {
	var out []string
	for _, l := range hygiene.MetaLines(hygiene.MetaOf(all, fp), time.Now()) {
		out = append(out, audit.Clean(l))
	}
	return out
}
