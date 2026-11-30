package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/copyid"
	"github.com/ollykeran/sshush/internal/hostrules"
	"github.com/ollykeran/sshush/internal/knownhosts"
	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/sshsig"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/transport"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/spf13/cobra"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func newCopyIDCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "copy-id [user@]host",
		Short: "Let a key in to a server, as ssh-copy-id does",
		Long: "Sign in to a server and add a key of the agent's to ~/.ssh/authorized_keys there, unless it is there already. " +
			"It signs in with the agent's keys, or where they are not taken asks for your password there. " +
			"The server's key is checked against known_hosts, and you are asked about one that is not in it.\n\n" +
			"The host's name, user and port are looked up in ssh config where there is an ssh to ask. " +
			"Without -i, the agent's only key is used, or the one whose hosts are this one (see 'sshush hosts').",
		Example: "sshush copy-id me@server.example\nsshush copy-id -i work -p 2222 me@server.example",
		Args:    cobra.ExactArgs(1),
		RunE:    runCopyID,
	}
	cmd.Flags().StringP("identity", "i", "", "the key: its fingerprint or comment in the agent, or the file of its public key")
	cmd.Flags().IntP("port", "p", 0, "the server's port")
	return cmd
}

// plainError is err as the commands print it.
func plainError(err error) error {
	if err == nil {
		return nil
	}
	var se *style.StyledError
	if errors.As(err, &se) {
		return err
	}
	return style.NewOutput().Error(audit.Clean(err.Error())).AsError()
}

// agentKeys opens the agent of cmd's config and lists its keys.
func agentKeys(cmd *cobra.Command) (*agent.Session, *config.Config, []hostrules.Key, error) {
	s, err := openAgentFor(cmd)
	if err != nil {
		return nil, nil, nil, err
	}
	cfg := configFrom(cmd)
	list, err := hostrules.List(s, *cfg)
	return agentKeysOf(s, cfg, list, err)
}

// allAgentKeys is agentKeys, with those of a vault that are not loaded.
func allAgentKeys(cmd *cobra.Command) (*agent.Session, *config.Config, []hostrules.Key, error) {
	s, err := openAgentFor(cmd)
	if err != nil {
		return nil, nil, nil, err
	}
	cfg := configFrom(cmd)
	list, err := hostrules.All(s, *cfg)
	return agentKeysOf(s, cfg, list, err)
}

func agentKeysOf(s *agent.Session, cfg *config.Config, list []hostrules.Key, err error) (*agent.Session, *config.Config, []hostrules.Key, error) {
	if err != nil {
		s.Close()
		if errors.Is(err, agent.ErrVaultLocked) {
			return nil, nil, nil, style.NewOutput().Error("the agent is locked; unlock it first with 'sshush unlock'").AsError()
		}
		return nil, nil, nil, plainError(err)
	}
	return s, cfg, list, nil
}

// pickKey is the key name names, or the agent's only one.
func pickKey(list []hostrules.Key, name string) (hostrules.Key, error) {
	k, err := hostrules.Find(list, name)
	if err != nil && name != "" {
		// Not a name of the agent's: perhaps a file, of a key it need not have.
		if pub, ferr := sshsig.PublicKey(utils.ExpandHomeDirectory(name)); ferr == nil {
			for _, k := range list {
				if k.Fingerprint() == ssh.FingerprintSHA256(pub) {
					return k, nil
				}
			}
			return hostrules.Key{Public: pub}, nil
		}
	}
	return k, plainError(err)
}

// sshG is what ssh's config says of a target, or "" where there is no ssh.
func sshG(ctx context.Context, t copyid.Target) string {
	program := "ssh"
	if root := os.Getenv("SystemRoot"); root != "" {
		if p := filepath.Join(root, "System32", "OpenSSH", "ssh.exe"); fileIsThere(p) {
			program = p
		}
	}
	var args []string
	if t.User != "" {
		args = append(args, "-l", t.User)
	}
	cmd := exec.CommandContext(ctx, program, append(args, "-G", t.Host)...)
	platform.HideWindow(cmd)
	out, _ := cmd.Output()
	return string(out)
}

func fileIsThere(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func runCopyID(cmd *cobra.Command, args []string) error {
	target, err := copyid.ParseTarget(args[0])
	if err != nil {
		return plainError(err)
	}
	if cmd.Flags().Changed("port") {
		target.Port, _ = cmd.Flags().GetInt("port")
		if target.Port < 1 || target.Port > 65535 {
			return plainError(fmt.Errorf("%d is not a port", target.Port))
		}
	}
	parent := cmd.Context()
	if parent == nil {
		parent = context.Background()
	}
	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()

	s, _, list, err := agentKeys(cmd)
	if err != nil {
		return err
	}
	defer s.Close()
	name, _ := cmd.Flags().GetString("identity")
	var key hostrules.Key
	if name == "" && len(list) > 1 {
		var mine []hostrules.Key
		for _, k := range list {
			if agent.HostMatches(k.Hosts, target.Host) {
				mine = append(mine, k)
			}
		}
		if len(mine) == 1 {
			key = mine[0]
		}
	}
	if key.Public == nil {
		if key, err = pickKey(list, name); err != nil {
			return err
		}
	}
	return letIn(ctx, cmd, s, list, key, args[0], target.Port)
}

// letIn lets key in to host, [user@]host, on port, or with 0 the one it says.
func letIn(ctx context.Context, cmd *cobra.Command, s *agent.Session, list []hostrules.Key, key hostrules.Key, host string, port int) error {
	o, done, err := serverOptions(ctx, cmd, s, list, host, port)
	if err != nil {
		return err
	}
	defer done()
	result, err := copyid.Copy(ctx, o, key.Public, key.Comment)
	if err != nil {
		return plainError(err)
	}
	said := "added the key to " + o.Target.String()
	if result == copyid.Present {
		said = "the key is already let in to " + o.Target.String()
	}
	style.NewOutput().Success(said).Info("key: " + key.Fingerprint() + "  " + audit.Clean(key.Comment)).PrintErr()
	return nil
}

// serverOptions is how to sign in to host with the agent's keys, or what the
// user is asked. done is for when that is over.
func serverOptions(ctx context.Context, cmd *cobra.Command, s *agent.Session, list []hostrules.Key, host string, port int) (o copyid.Options, done func(), err error) {
	target, err := copyid.ParseTarget(host)
	if err != nil {
		return o, nil, plainError(err)
	}
	if port != 0 {
		target.Port = port
	}
	if target, err = copyid.Resolve(target, sshG(ctx, target)); err != nil {
		return o, nil, plainError(err)
	}
	conn, err := transport.Dial(s.SocketPath())
	if err != nil {
		return o, nil, plainError(err)
	}
	in, out := stdinReader(), cmd.ErrOrStderr()
	return copyid.Options{
		Target:     target,
		Signers:    func() ([]ssh.Signer, error) { return orderedSigners(sshagent.NewClient(conn), target.Host, list) },
		Password:   func() (string, error) { return askSecret(target.User + "@" + target.Host + "'s password:") },
		Answer:     func(q string, echo bool) (string, error) { return askServer(in, out, q, echo) },
		Trust:      func(host string, k ssh.PublicKey) (bool, error) { return askTrust(in, out, host, k) },
		KnownHosts: knownhosts.Files(),
	}, func() { _ = conn.Close() }, nil
}

// orderedSigners is the agent's keys, those for the host first and those for
// others last.
func orderedSigners(a sshagent.Agent, host string, list []hostrules.Key) ([]ssh.Signer, error) {
	signers, err := a.Signers()
	if err != nil {
		return nil, err
	}
	rank := func(s ssh.Signer) int {
		fp := agent.KeyFingerprint(s.PublicKey())
		i := slices.IndexFunc(list, func(k hostrules.Key) bool { return k.Fingerprint() == fp })
		switch {
		case i < 0 || len(list[i].Hosts) == 0:
			return 1
		case agent.HostMatches(list[i].Hosts, host):
			return 0
		}
		return 2
	}
	slices.SortStableFunc(signers, func(a, b ssh.Signer) int { return rank(a) - rank(b) })
	return signers, nil
}

func askSecret(prompt string) (string, error) {
	b, err := readPassphrase(prompt)
	if err != nil {
		return "", err
	}
	defer ClearBytes(b)
	return string(b), nil
}

// askServer puts a server's question, which may say anything, to the user.
func askServer(in *bufio.Reader, out io.Writer, question string, echo bool) (string, error) {
	var lines []string
	for l := range strings.Lines(question) {
		lines = append(lines, audit.Clean(strings.TrimRight(l, "\r\n")))
	}
	last := len(lines) - 1
	if last < 0 {
		lines, last = []string{""}, 0
	}
	for _, l := range lines[:last] {
		fmt.Fprintln(out, l)
	}
	if !echo {
		return askSecret(lines[last])
	}
	fmt.Fprint(out, lines[last])
	answer, err := in.ReadString('\n')
	if err != nil && answer == "" {
		return "", err
	}
	return strings.TrimRight(answer, "\r\n"), nil
}

// askTrust asks about a host's key as ssh does.
func askTrust(in *bufio.Reader, out io.Writer, host string, key ssh.PublicKey) (bool, error) {
	fp := ssh.FingerprintSHA256(key)
	fmt.Fprintf(out, "The authenticity of %s can't be established.\nIts %s key's fingerprint is %s.\n"+
		"Are you sure you want to continue connecting (yes/no/[fingerprint])? ", host, key.Type(), fp)
	for {
		line, err := in.ReadString('\n')
		switch answer := strings.TrimSpace(line); {
		case strings.EqualFold(answer, "yes"), answer == fp:
			return true, nil
		case strings.EqualFold(answer, "no"), err != nil:
			return false, nil
		}
		fmt.Fprint(out, "Please type 'yes', 'no' or the fingerprint: ")
	}
}
