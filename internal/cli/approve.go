package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/approval"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/spf13/cobra"
	ssh "golang.org/x/crypto/ssh"
)

func newApproveCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "approve [id]",
		Short: "Answer programs that wait to use a key",
		Long: "Answer the requests to use a key that wait for approval (see [approval] in config, and 'sshush policy'). " +
			"With an ID, allow that request, or with --deny refuse it; without one, show each that waits and ask. " +
			"With --watch, keep asking until interrupted: that is what lets the agent ask at all where neither the tray nor the TUI is running.",
		Example: "sshush approve --watch\nsshush approve 1f2e3d4c --for 15m\nsshush approve 1f2e3d4c --deny",
		Args:    cobra.MaximumNArgs(1),
		RunE:    runApprove,
	}
	cmd.Flags().Bool("deny", false, "refuse the request")
	cmd.Flags().String("for", "", "how long to allow it for: once, 15m, 1h or until-lock (default [approval].remember)")
	cmd.Flags().Bool("all-apps", false, "allow every program on this machine to use the key for that long")
	cmd.Flags().BoolP("watch", "w", false, "keep asking until interrupted")
	cmd.MarkFlagsMutuallyExclusive("deny", "for")
	cmd.MarkFlagsMutuallyExclusive("deny", "all-apps")
	return cmd
}

// openAgentFor opens a session to the agent of cmd's config.
func openAgentFor(cmd *cobra.Command) (*agent.Session, error) {
	cfg := configFrom(cmd)
	if cfg == nil {
		return nil, style.NewOutput().Error("config not loaded").AsError()
	}
	socketPath, err := getSocketPath(cfg)
	if err != nil {
		return nil, style.NewOutput().Error("failed to get socket path").AsError()
	}
	s, err := agent.Open(socketPath)
	if err != nil {
		return nil, style.NewOutput().Error("Agent not running. Please start the agent with 'sshush start'").AsError()
	}
	return s, nil
}

// approvalError explains why the agent would not do something about approval.
func approvalError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, agent.ErrRefused):
		return style.NewOutput().Error("the agent refused: it takes this only from sshush on the machine it runs on, or its WSL").AsError()
	case errors.Is(err, agent.ErrOpUnknown), errors.Is(err, agent.ErrOpUnsupported):
		return style.NewOutput().Error("the running agent does not ask for approval (it is not sshush's, or is older: restart it)").AsError()
	case errors.Is(err, agent.ErrVaultLocked):
		return style.NewOutput().Error("the agent is locked; unlock it first with 'sshush unlock'").AsError()
	}
	return style.NewOutput().Error(err.Error()).AsError()
}

// answerError explains why an answer was not taken.
func answerError(err error) error {
	switch {
	case errors.Is(err, agent.ErrIdentityNotFound):
		return style.NewOutput().Error("no such request is waiting; it may have timed out or been answered").AsError()
	case errors.Is(err, agent.ErrRefused):
		return style.NewOutput().Error("denied: you could not be verified, or the agent does not take the answer from here").AsError()
	case errors.Is(err, agent.ErrBadRequest):
		return style.NewOutput().Error("the request is being answered already").AsError()
	}
	return approvalError(err)
}

func runApprove(cmd *cobra.Command, args []string) error {
	answer := agent.ApprovalAnswer{Allow: true}
	answer.Scope, _ = cmd.Flags().GetString("for")
	answer.AllApps, _ = cmd.Flags().GetBool("all-apps")
	deny, _ := cmd.Flags().GetBool("deny")
	watch, _ := cmd.Flags().GetBool("watch")
	if answer.Scope != "" && !approval.ValidScope(answer.Scope) {
		return style.NewOutput().Error("--for must be once, 15m, 1h or until-lock").AsError()
	}
	if deny {
		answer = agent.ApprovalAnswer{}
	}
	if watch && len(args) > 0 {
		return style.NewOutput().Error("--watch takes no ID").AsError()
	}
	s, err := openAgentFor(cmd)
	if err != nil {
		return err
	}
	defer s.Close()
	if len(args) == 1 {
		answer.ID = args[0]
		if err := s.Approve(answer); err != nil {
			return answerError(err)
		}
		return nil
	}

	in, out := bufio.NewReader(cmd.InOrStdin()), cmd.OutOrStdout()
	state, err := s.Approvals(0, 0)
	if err != nil {
		return approvalError(err)
	}
	if !watch {
		if len(state.Pending) == 0 {
			style.NewOutput().Info("Nothing is waiting for approval.").PrintErr()
		}
		for _, r := range state.Pending {
			if err := askApproval(in, out, s, r, answer, deny); err != nil {
				return err
			}
		}
		return nil
	}
	parent := cmd.Context()
	if parent == nil {
		parent = context.Background()
	}
	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	ended := make(chan error, 1)
	go func() { ended <- watchApprovals(ctx, in, out, s.SocketPath(), answer, deny) }()
	select {
	case err := <-ended:
		return err
	case <-ctx.Done(): // a question may be waiting for a line that never comes
		return nil
	}
}

func watchApprovals(ctx context.Context, in *bufio.Reader, out io.Writer, socketPath string, answer agent.ApprovalAnswer, deny bool) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The question is asked apart from the waiting, which goes on meanwhile.
	states := make(chan agent.ApprovalState, 1)
	go approval.Follow(ctx, func() string { return socketPath }, func(st agent.ApprovalState) {
		select {
		case <-states: // the newest is all that counts
		default:
		}
		states <- st
	})
	fmt.Fprintln(out, "Waiting for programs that ask to use a key. Ctrl+C stops.")
	asked := map[string]bool{}
	for {
		select {
		case <-ctx.Done():
			return nil
		case st := <-states:
			for _, r := range st.Pending {
				if asked[r.ID] || time.Now().After(r.Expires) {
					continue
				}
				asked[r.ID] = true
				s, err := agent.Open(socketPath)
				if err != nil {
					continue
				}
				err = askApproval(in, out, s, r, answer, deny)
				s.Close()
				if errors.Is(err, io.EOF) {
					return err
				}
				if err != nil {
					fmt.Fprintln(out, err)
				}
			}
		}
	}
}

// askApproval shows r and answers it with what is typed, where with gives what
// allowing it means.
func askApproval(in *bufio.Reader, out io.Writer, s *agent.Session, r agent.ApprovalRequest, with agent.ApprovalAnswer, deny bool) error {
	fmt.Fprintf(out, "\nRequest %s\n  %s\n", r.ID, strings.Join(approval.Lines(r), "\n  "))
	with.ID = r.ID
	if !deny {
		choices := "[o]nce, [d]eny"
		if r.Cacheable {
			choices = "[o]nce, [m] 15 minutes, [h]our, until [l]ock, [d]eny"
		}
		fmt.Fprintf(out, "Allow? %s (default deny): ", choices)
		line, err := in.ReadString('\n')
		if err != nil && line == "" {
			return io.EOF
		}
		with.Allow = true
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "o", "once":
			with.Scope = agent.ScopeOnce
		case "m", "15m":
			with.Scope = agent.Scope15m
		case "h", "1h":
			with.Scope = agent.Scope1h
		case "l", "until-lock":
			with.Scope = agent.ScopeUntilLock
		default:
			with.Allow, with.Scope = false, ""
		}
	}
	if err := s.Approve(with); err != nil {
		return answerError(err)
	}
	return nil
}

func newGrantsCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "grants [id]",
		Short: "Show which programs may use which keys without asking",
		Long: "List the approvals the agent remembers, which end when they run out, or the agent is locked or stops. " +
			"With --revoke, take back the one with the given ID, or without an ID all of them.",
		Example: "sshush grants\nsshush grants --revoke",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := openAgentFor(cmd)
			if err != nil {
				return err
			}
			defer s.Close()
			revoke, _ := cmd.Flags().GetBool("revoke")
			id := strings.Join(args, "")
			if revoke {
				err := s.RevokeGrants(id)
				if errors.Is(err, agent.ErrIdentityNotFound) {
					return style.NewOutput().Error("there is no grant " + id).AsError()
				}
				if err != nil {
					return approvalError(err)
				}
				style.NewOutput().Success("Revoked.").PrintErr()
				return nil
			}
			grants, err := s.Grants()
			if err != nil {
				return approvalError(err)
			}
			if len(grants) == 0 {
				style.NewOutput().Info("No program may use a key without asking first.").PrintErr()
			}
			for _, g := range grants {
				if id == "" || g.ID == id {
					fmt.Fprintln(cmd.OutOrStdout(), g.ID+"  "+approval.GrantLine(g))
				}
			}
			return nil
		},
	}
	cmd.Flags().Bool("revoke", false, "take back the grant, or with no ID all of them")
	return cmd
}

func newPolicyCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy [key]",
		Short: "Show or change what is asked before a key is used",
		Long: "Show the policies of the agent's keys, or change that of the key with this fingerprint or comment. " +
			"A vault keeps them; in keys mode they last until the agent stops.\n\n" +
			"--confirm always asks before every use, as ssh-add -c does. --forward says what becomes of requests from a host the agent is " +
			"forwarded to: allow, deny, ask, or default to treat them as any other. --host, which can be repeated, limits forwarded " +
			"requests to signing in to servers with these host key fingerprints; --host none lifts the limit. " +
			"That a connection is forwarded, and to where, is known from OpenSSH 8.9 and later.",
		Example: "sshush policy\nsshush policy work --confirm always\nsshush policy work --forward deny",
		Args:    cobra.MaximumNArgs(1),
		RunE:    runPolicy,
	}
	cmd.Flags().String("confirm", "", "always or never")
	cmd.Flags().String("forward", "", "allow, deny, ask or default")
	cmd.Flags().StringSlice("host", nil, "fingerprint of a host key forwarded requests may sign in to, or none")
	return cmd
}

func runPolicy(cmd *cobra.Command, args []string) error {
	changing := cmd.Flags().Changed("confirm") || cmd.Flags().Changed("forward") || cmd.Flags().Changed("host")
	if changing && len(args) == 0 {
		return style.NewOutput().Error("name the key to change, by its fingerprint or comment").AsError()
	}
	s, err := openAgentFor(cmd)
	if err != nil {
		return err
	}
	defer s.Close()
	policies, err := s.KeyPolicies()
	if err != nil {
		return approvalError(err)
	}
	keys, err := s.List()
	if err != nil {
		return approvalError(err)
	}
	found := 0
	fp := ""
	for _, k := range keys {
		kfp := ssh.FingerprintSHA256(k)
		if len(args) == 1 && args[0] != kfp && args[0] != k.Comment {
			continue
		}
		found++
		fp = kfp
		if !changing {
			fmt.Fprintf(cmd.OutOrStdout(), "%s  %s  %s\n", kfp, audit.Clean(k.Comment), policyText(policies[kfp]))
		}
	}
	if len(args) == 0 || (!changing && found > 0) {
		return nil
	}
	switch found {
	case 0:
		return style.NewOutput().Error("the agent holds no key " + args[0]).AsError()
	case 1:
	default:
		return style.NewOutput().Error("several keys are called " + args[0] + "; name it by its fingerprint").AsError()
	}

	p := policies[fp]
	confirm, _ := cmd.Flags().GetString("confirm")
	switch confirm {
	case "":
	case "always", "never":
		p.Confirm = confirm == "always"
	default:
		return style.NewOutput().Error("--confirm must be always or never").AsError()
	}
	forward, _ := cmd.Flags().GetString("forward")
	switch forward {
	case "":
	case "default":
		p.Forward = ""
	default:
		p.Forward = forward
	}
	if cmd.Flags().Changed("host") {
		p.Hosts, _ = cmd.Flags().GetStringSlice("host")
		if slices.Equal(p.Hosts, []string{"none"}) {
			p.Hosts = nil
		}
		for _, h := range p.Hosts {
			if !strings.HasPrefix(h, "SHA256:") {
				return style.NewOutput().Error("--host takes a host key's fingerprint, as 'ssh-keygen -lf' prints it (SHA256:…)").AsError()
			}
		}
	}
	if !p.Valid() {
		return style.NewOutput().Error("--forward must be allow, deny, ask or default").AsError()
	}
	if err := s.SetKeyPolicy(fp, p); err != nil {
		return approvalError(err)
	}
	style.NewOutput().Success(fp + "  " + policyText(p)).PrintErr()
	return nil
}

func policyText(p agent.KeyPolicy) string {
	confirm, forward := "never", "default"
	if p.Confirm {
		confirm = "always"
	}
	if p.Forward != "" {
		forward = p.Forward
	}
	text := "confirm=" + confirm + " forward=" + forward
	if len(p.Hosts) > 0 {
		text += " hosts=" + strings.Join(p.Hosts, ",")
	}
	return text
}

// parseLifetime reads ssh-add's -t: seconds, or amounts with units, such as
// 1h30m or 2d.
func parseLifetime(s string) (time.Duration, error) {
	bad := fmt.Errorf("--lifetime %q: want seconds, or a length of time such as 30m, 8h or 1w2d", s)
	units := map[byte]uint64{'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}
	const longest = 1<<32 - 1 // seconds, as the protocol carries them
	var total, n uint64
	digits := false
	for i := 0; i < len(s); i++ {
		c := s[i] | 0x20 // lower case
		unit, isUnit := units[c]
		switch {
		case s[i] >= '0' && s[i] <= '9':
			n, digits = n*10+uint64(s[i]-'0'), true
		case isUnit && digits:
			total, n, digits = total+n*unit, 0, false
		default:
			return 0, bad
		}
		if n > longest || total > longest {
			return 0, bad
		}
	}
	if total += n; total == 0 || total > longest {
		return 0, bad
	}
	return time.Duration(total) * time.Second, nil
}
