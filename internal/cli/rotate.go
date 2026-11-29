package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/copyid"
	"github.com/ollykeran/sshush/internal/forge"
	"github.com/ollykeran/sshush/internal/hostrules"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/vault"
	"github.com/ollykeran/sshush/internal/vaultops"
	"github.com/spf13/cobra"
	ssh "golang.org/x/crypto/ssh"
)

func newRotateCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rotate <key>",
		Short: "Replace a key in the vault with a new one",
		Long: "Make a new key, of the same type or a better one, with the hosts, policy, tags and constraints of the old one, " +
			"and offer to let it in to the hosts the old one is for, and to add it to your GitHub account. " +
			"The old key stays in the vault, marked to be removed on a date, which 'sshush audit' and the tray remind you of.\n\n" +
			"Then --finish removes the old key: from the servers, signing in with another key so that you are not shut out, and from the vault.",
		Example: "sshush rotate work\nsshush rotate work --deploy me@server.example --retire-in 14\nsshush rotate --finish work",
		Args:    cobra.ExactArgs(1),
		RunE:    runRotate,
	}
	f := cmd.Flags()
	f.String("type", "", "the new key's type: ed25519, ecdsa or rsa (default: the old one's, or better)")
	f.Int("bits", 0, "the new key's size, for ecdsa and rsa")
	f.String("comment", "", "the new key's comment (default: the old one's, with the month)")
	f.Int("retire-in", int(vaultops.DefaultRetire/(24*time.Hour)), "how many days to keep the old key")
	f.StringArray("deploy", nil, "let the new key in to this [user@]host (repeatable), without asking about others")
	f.Bool("github", false, "add the new key to your GitHub account, without asking")
	f.Bool("no-deploy", false, "do not offer to let the new key in anywhere")
	f.Bool("finish", false, "remove a key that was replaced from the servers and the vault")
	cmd.MarkFlagsMutuallyExclusive("deploy", "no-deploy")
	return cmd
}

func runRotate(cmd *cobra.Command, args []string) error {
	if configFrom(cmd) == nil {
		return style.NewOutput().Error("config not loaded").AsError()
	}
	env, err := vaultEnv(cmd)
	if err != nil {
		return err
	}
	parent := cmd.Context()
	if parent == nil {
		parent = context.Background()
	}
	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	if finish, _ := cmd.Flags().GetBool("finish"); finish {
		return finishRotation(ctx, cmd, env, args[0])
	}
	days, _ := cmd.Flags().GetInt("retire-in")
	if days < 0 || days > 3650 {
		return plainError(errors.New("--retire-in is from 0 to 3650 days"))
	}
	var o vaultops.RotateOptions
	o.Type, _ = cmd.Flags().GetString("type")
	o.Bits, _ = cmd.Flags().GetInt("bits")
	o.Comment, _ = cmd.Flags().GetString("comment")
	o.RetireOn = time.Now().AddDate(0, 0, days).Format(agent.DateFormat)
	if o.Bits != 0 && o.Type == "" {
		return plainError(errors.New("--bits goes with --type"))
	}
	hosts, err := rotationHosts(cmd, args[0], env)
	if err != nil {
		return err
	}
	res, err := vaultops.Rotate(env, args[0], o)
	if err != nil {
		return vaultError(err)
	}
	out := style.NewOutput().Success("made " + audit.Clean(res.New.Comment) + " in place of " + audit.Clean(res.Old.Comment)).
		Info("new: " + res.New.Fingerprint + "  " + res.New.KeyType).
		Info("old: " + res.Old.Fingerprint + "  to be removed on " + res.RetireOn)
	if len(res.Old.Certificates) > 0 {
		out.Warn("The old key's certificates are not the new one's: have it signed, then 'sshush add' the certificate.")
	}
	out.PrintErr()
	deployErr := deployRotated(ctx, cmd, res, hosts)
	style.NewOutput().Info("Once nothing needs the old key: sshush rotate --finish " + res.Old.Fingerprint).PrintErr()
	return deployErr
}

// rotationHosts is the hosts of the key selector, read before it is replaced.
func rotationHosts(cmd *cobra.Command, selector string, env vaultops.Env) (agent.KeyHosts, error) {
	id, err := vaultops.Find(env, selector)
	if err != nil {
		return agent.KeyHosts{}, vaultError(err)
	}
	s, _, list, err := allAgentKeys(cmd)
	if err != nil {
		return agent.KeyHosts{}, err
	}
	defer s.Close()
	k, _ := hostrules.Find(list, id.Fingerprint)
	return k.KeyHosts, nil
}

// deployRotated lets the new key in where the old one is for. What fails there
// can be done again, with the key made all the same.
func deployRotated(ctx context.Context, cmd *cobra.Command, res vaultops.RotateResult, hosts agent.KeyHosts) error {
	s, cfg, list, err := allAgentKeys(cmd)
	if err != nil {
		return err
	}
	defer s.Close()
	k, err := hostrules.Find(list, res.New.Fingerprint)
	if err != nil {
		return plainError(err)
	}
	if hosts.FromConfig {
		// A rule of the config's is for one key; the vault's were copied.
		k.FromConfig = true
		if err := hostrules.Set(s, *cfg, k, hosts.Hosts); err != nil {
			style.NewOutput().Warn("the config's rule for the old key was not made for the new one: " + err.Error()).PrintErr()
		}
	}
	targets, _ := cmd.Flags().GetStringArray("deploy")
	none, _ := cmd.Flags().GetBool("no-deploy")
	in := stdinReader()
	toGitHub, _ := cmd.Flags().GetBool("github")
	ask := isTTY(os.Stdin) && !none
	if len(targets) == 0 && ask {
		for _, h := range copyid.Deployable(hosts.Hosts) {
			if confirm(cmd, in, "Let the new key in to "+h+"?") {
				targets = append(targets, h)
			}
		}
	}
	if !toGitHub && ask && forGitHub(hosts.Hosts) {
		toGitHub = confirm(cmd, in, "Add the new key to your GitHub account?")
	}
	var errs []error
	for _, t := range targets {
		if err := letIn(ctx, cmd, s, list, k, t, 0); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t, err))
		}
	}
	if toGitHub {
		if err := addToForge(ctx, forge.GitHub, k, false); err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return style.NewOutput().Error(audit.Clean(strings.ReplaceAll(err.Error(), "\n", "; "))).
			Info("The new key is in the vault; let it in with 'sshush copy-id -i " + k.Fingerprint() + " HOST'.").AsError()
	}
	return nil
}

// finishRotation removes the key selector, which was replaced, from the hosts
// it is for and from the vault.
func finishRotation(ctx context.Context, cmd *cobra.Command, env vaultops.Env, selector string) error {
	id, err := vaultops.Find(env, selector)
	if err != nil {
		return vaultError(err)
	}
	if id.Meta.RetireOn == "" {
		return style.NewOutput().Error(audit.Clean(id.Comment) + " has not been replaced").
			Info("'sshush rotate' replaces it; 'sshush vault remove' removes it all the same.").AsError()
	}
	hosts, err := rotationHosts(cmd, id.Fingerprint, env)
	if err != nil {
		return err
	}
	in := stdinReader()
	targets, _ := cmd.Flags().GetStringArray("deploy")
	none, _ := cmd.Flags().GetBool("no-deploy")
	if len(targets) == 0 && isTTY(os.Stdin) && !none {
		for _, h := range copyid.Deployable(hosts.Hosts) {
			if confirm(cmd, in, "Remove the old key from "+h+"?") {
				targets = append(targets, h)
			}
		}
	}
	var failed []string
	for _, t := range targets {
		if err := letOut(ctx, cmd, id, t); err != nil {
			style.NewOutput().Warn(t + ": " + audit.Clean(err.Error())).PrintErr()
			failed = append(failed, t)
		}
	}
	question := "Remove " + audit.Clean(id.Comment) + " (" + id.Fingerprint + ") from the vault? It cannot be undone."
	if len(failed) > 0 {
		question = "It is still let in to " + strings.Join(failed, ", ") + ". " + question
	}
	if !confirm(cmd, in, question) {
		return style.NewOutput().Error("the key was not removed from the vault").AsError()
	}
	if _, err := vaultops.Remove(env, []string{id.Fingerprint}); err != nil {
		return vaultError(err)
	}
	out := style.NewOutput().Success("removed " + audit.Clean(id.Comment) + " from the vault")
	if forGitHub(hosts.Hosts) {
		out.Info("Delete it from your GitHub account too: " + forge.GitHub.URL)
	}
	out.PrintErr()
	return nil
}

// letOut takes the key id out of those a server lets in.
func letOut(ctx context.Context, cmd *cobra.Command, id vault.IdentityInfo, host string) error {
	pub, err := ssh.ParsePublicKey(id.PublicKey)
	if err != nil {
		return err
	}
	s, _, list, err := allAgentKeys(cmd)
	if err != nil {
		return err
	}
	defer s.Close()
	o, done, err := serverOptions(ctx, cmd, s, list, host, 0)
	if err != nil {
		return err
	}
	defer done()
	err = copyid.Remove(ctx, o, pub)
	if errors.Is(err, copyid.ErrAbsent) {
		style.NewOutput().Info("the key is not let in to " + o.Target.String()).PrintErr()
		return nil
	}
	if err != nil {
		return err
	}
	style.NewOutput().Success("removed the key from " + o.Target.String()).PrintErr()
	return nil
}

func forGitHub(hosts []string) bool { return agent.HostMatches(hosts, "github.com") }

// confirm asks a question whose answer is no unless it is yes.
func confirm(cmd *cobra.Command, in *bufio.Reader, question string) bool {
	fmt.Fprint(cmd.ErrOrStderr(), question+" [y/N] ")
	line, _ := in.ReadString('\n')
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes"
}

// stdinReader is what passphrases are read from too, when stdin is a pipe.
func stdinReader() *bufio.Reader {
	stdinLineReader.Do(func() { stdinLineReader.r = bufio.NewReader(os.Stdin) })
	return stdinLineReader.r
}
