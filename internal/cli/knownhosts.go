package cli

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/copyid"
	"github.com/ollykeran/sshush/internal/knownhosts"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/spf13/cobra"
	ssh "golang.org/x/crypto/ssh"
)

func newKnownHostsCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "known-hosts", Short: "Look through known_hosts, and clean it up"}
	list := &cobra.Command{
		Use:   "list [text]",
		Short: "List the hosts in known_hosts, or those with text in them",
		Long:  "List the hosts in known_hosts. Names that are hashed there cannot be read; a whole host name as text finds its entry all the same.",
		Args:  cobra.MaximumNArgs(1),
		RunE:  runKnownHostsList,
	}
	remove := &cobra.Command{
		Use:   "remove <host>",
		Short: "Take a host's keys out of known_hosts",
		Long: "Take a host's keys out of known_hosts, as ssh-keygen -R does; the file as it was is kept as known_hosts.old. " +
			"The next ssh there asks about its key again: take out one that changed only if you know why it did.",
		Example: "sshush known-hosts remove server.example\nsshush known-hosts remove '[server.example]:2222'",
		Args:    cobra.ExactArgs(1),
		RunE:    runKnownHostsRemove,
	}
	check := &cobra.Command{
		Use:   "check <host>",
		Short: "Ask a host for its key, and compare it with known_hosts",
		Long:  "Connect to a host, as host or host:port, ask for its key and compare it with known_hosts. Nothing is signed in to, and nothing is changed.",
		Args:  cobra.ExactArgs(1),
		RunE:  runKnownHostsCheck,
	}
	cmd.AddCommand(list, remove, check)
	return cmd
}

func runKnownHostsList(cmd *cobra.Command, args []string) error {
	path, err := knownhosts.Path()
	if err != nil {
		return plainError(err)
	}
	entries, err := knownhosts.List(path)
	if err != nil {
		return plainError(err)
	}
	for _, e := range entries {
		if len(args) == 1 && !e.Matches(args[0]) && !strings.Contains(strings.ToLower(e.Names()), strings.ToLower(args[0])) {
			continue
		}
		mark := ""
		if e.Marker != "" {
			mark = "  @" + e.Marker
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%d  %s  %s  %s%s\n", e.Line, audit.Clean(e.Names()), e.Key.Type(), ssh.FingerprintSHA256(e.Key), mark)
	}
	return nil
}

func runKnownHostsRemove(cmd *cobra.Command, args []string) error {
	path, err := knownhosts.Path()
	if err != nil {
		return plainError(err)
	}
	removed, err := knownhosts.Remove(path, args[0])
	if err != nil {
		return plainError(err)
	}
	if len(removed) == 0 {
		return style.NewOutput().Error("known_hosts has no " + audit.Clean(args[0])).AsError()
	}
	out := style.NewOutput()
	for _, e := range removed {
		out.Success("removed " + audit.Clean(e.Names()) + "  " + e.Key.Type() + "  " + ssh.FingerprintSHA256(e.Key))
	}
	out.Info("The file as it was is known_hosts.old").PrintErr()
	return nil
}

func runKnownHostsCheck(cmd *cobra.Command, args []string) error {
	t, err := copyid.ParseTarget(args[0])
	if err != nil {
		return plainError(err)
	}
	if t.Port == 0 {
		t.Port = 22
	}
	checker, err := knownhosts.NewChecker(knownhosts.Files()...)
	if err != nil {
		return plainError(err)
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", t.Addr())
	if err != nil {
		return plainError(err)
	}
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	key, verdict, err := checker.FetchKey(conn, t.Addr())
	if err != nil {
		return plainError(err)
	}
	shown := key.Type() + "  " + ssh.FingerprintSHA256(key)
	switch verdict {
	case knownhosts.Known:
		style.NewOutput().Success("the host's key is the one in known_hosts").Info(shown).PrintTo(cmd.OutOrStdout())
		return nil
	case knownhosts.Unknown:
		style.NewOutput().Warn("the host is not in known_hosts").Info(shown).PrintTo(cmd.OutOrStdout())
		return nil
	case knownhosts.Revoked:
		return style.NewOutput().Error("the host's key is marked as revoked in known_hosts").Info(shown).AsError()
	}
	out := style.NewOutput().Error("the host's key is not the one in known_hosts").Info("now: " + shown)
	for _, e := range checker.For(t.Addr()) {
		out.Info("known: " + e.Key.Type() + "  " + ssh.FingerprintSHA256(e.Key))
	}
	return out.Info("Somebody may be posing as the host. If its key was really changed, 'sshush known-hosts remove' takes the old one out.").AsError()
}
