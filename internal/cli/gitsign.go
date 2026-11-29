package cli

import (
	"bufio"
	"context"
	"fmt"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/forge"
	"github.com/ollykeran/sshush/internal/gitsign"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/spf13/cobra"
	ssh "golang.org/x/crypto/ssh"
)

func newGitCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "git", Short: "Set git up to use the agent"}
	signing := &cobra.Command{Use: "signing", Short: "Sign git commits with a key of the agent's"}
	setup := &cobra.Command{
		Use:   "setup",
		Short: "Have git sign commits with a key of the agent's",
		Long: "Set git's gpg.format, user.signingkey and gpg.ssh.program so that commits and tags are signed with a key of the agent's, " +
			"and list the key as yours in the file of allowed signers, so that git can verify them. What changes is shown first, " +
			"and you are asked when something you had set is replaced.\n\n" +
			"git runs sshush-sign to sign, which comes with sshush and works from any program; --ssh-keygen has it run ssh-keygen instead " +
			"(on Windows the one in System32, as Git's own cannot reach the agent).",
		Example: "sshush git signing setup\nsshush git signing setup --key work --sign-commits --github",
		Args:    cobra.NoArgs,
		RunE:    runGitSigningSetup,
	}
	f := setup.Flags()
	f.String("key", "", "the key, by its fingerprint or comment (default the agent's only one)")
	f.Bool("global", false, "for all of your repositories (the default)")
	f.Bool("local", false, "for the repository you are in")
	f.Bool("sign-commits", false, "sign every commit, without git commit -S (commit.gpgsign)")
	f.Bool("ssh-keygen", false, "sign with ssh-keygen rather than sshush-sign")
	f.Bool("github", false, "add the key to your GitHub account as a signing key, too")
	f.BoolP("yes", "y", false, "replace what is set without asking")
	setup.MarkFlagsMutuallyExclusive("global", "local")
	status := &cobra.Command{
		Use:   "status",
		Short: "Show how git signs commits",
		Args:  cobra.NoArgs,
		RunE:  runGitSigningStatus,
	}
	signing.AddCommand(setup, status)
	cmd.AddCommand(signing)
	return cmd
}

func runGitSigningSetup(cmd *cobra.Command, _ []string) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	s, _, list, err := agentKeys(cmd)
	if err != nil {
		return err
	}
	defer s.Close()
	name, _ := cmd.Flags().GetString("key")
	key, err := pickKey(list, name)
	if err != nil {
		return err
	}
	o := gitsign.Options{Key: key.Public, Program: gitsign.Program()}
	o.Local, _ = cmd.Flags().GetBool("local")
	o.Commits, _ = cmd.Flags().GetBool("sign-commits")
	if keygen, _ := cmd.Flags().GetBool("ssh-keygen"); keygen {
		if o.Program = gitsign.KeygenProgram(); o.Program == "" {
			o.Program = "ssh-keygen" // git's own choice, over one set before
		}
	}
	plan, err := gitsign.MakePlan(ctx, gitsign.LocalGit, o)
	if err != nil {
		return plainError(err)
	}
	out := cmd.OutOrStdout()
	lines := plan.Lines()
	if len(lines) > 0 {
		fmt.Fprintf(out, "git config %s:\n", plan.Scope)
		for _, l := range lines {
			fmt.Fprintln(out, "  "+audit.Clean(l))
		}
		yes, _ := cmd.Flags().GetBool("yes")
		if plan.Replaces() && !yes && !confirmWSL(bufio.NewReader(cmd.InOrStdin()), out, "Replace what is set?") {
			return style.NewOutput().Error("nothing was changed").AsError()
		}
		if err := plan.Apply(ctx, gitsign.LocalGit); err != nil {
			return plainError(err)
		}
	}
	said := style.NewOutput().Success("git signs with " + key.Fingerprint() + "  " + audit.Clean(key.Comment))
	if !o.Commits {
		said.Info("Sign a commit with 'git commit -S', or every one with --sign-commits here.")
	}
	github, _ := cmd.Flags().GetBool("github")
	if !github {
		said.Info("For GitHub to show them as verified: sshush github add-key " + key.Fingerprint() + " --signing")
	}
	said.PrintErr()
	if github {
		return addToForge(ctx, forge.GitHub, key, true)
	}
	return nil
}

func runGitSigningStatus(cmd *cobra.Command, _ []string) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	st, err := gitsign.Look(ctx, gitsign.LocalGit)
	if err != nil {
		return plainError(err)
	}
	out := style.NewOutput()
	if st.Format != "ssh" {
		out.Info("git does not sign with SSH keys; 'sshush git signing setup' has it do so.").PrintTo(cmd.OutOrStdout())
		return nil
	}
	program := st.Program
	if program == "" {
		program = "ssh-keygen (git's own choice)"
	}
	out.Info("program: " + program)
	switch {
	case st.Key == nil:
		out.Warn("key: user.signingkey names no key that can be read")
	default:
		fp := ssh.FingerprintSHA256(st.Key)
		where := "not loaded in the agent"
		if s, err := openAgentFor(cmd); err != nil {
			where = "the agent is not running"
		} else {
			list, _ := s.List()
			for _, k := range list {
				if agent.KeyFingerprint(k) == fp {
					where = ""
				}
			}
			s.Close()
		}
		if where == "" {
			out.Success("key: " + fp + "  loaded")
		} else {
			out.Warn("key: " + fp + "  " + where)
		}
	}
	every := "only with git commit -S"
	if st.Commits {
		every = "every commit"
	}
	out.Info("signs: " + every)
	switch {
	case st.Signers == "":
		out.Warn("allowed signers: no file is set, so git cannot verify signatures")
	case !st.Allowed:
		out.Warn("allowed signers: " + utils.DisplayPath(st.Signers) + " does not have the key for " + st.Email)
	default:
		out.Info("allowed signers: " + utils.DisplayPath(st.Signers))
	}
	out.PrintTo(cmd.OutOrStdout())
	return nil
}
