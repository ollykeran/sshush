package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/spf13/cobra"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func newListCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "list",
		Short:   "List keys in the running agent",
		Example: "sshush list",
		Long:    "List keys in the running agent via the agent socket. This command is not affected by config.",
		Args:    argsNoneOrHelp,
		RunE:    runList,
	}
	cmd.Flags().BoolP("verbose", "v", false, "also show certificates, the destinations keys are constrained to, and when each was used and added")
	return cmd
}

func runList(cmd *cobra.Command, _ []string) error {
	cfg := configFrom(cmd)
	if cfg == nil {
		return style.NewOutput().Error("config not loaded").AsError()
	}
	socketPath, err := getSocketPath(cfg)
	if err != nil {
		return fmt.Errorf("cli: get socket path: %w", err)
	}
	session, err := agent.Open(socketPath)
	if err != nil {
		return fmt.Errorf("cli: list keys from socket: %w", err)
	}
	defer session.Close()
	keys, err := session.List()
	if err != nil {
		if down := windowsAgentDown(cfg); down != nil {
			return down
		}
		return fmt.Errorf("cli: list keys from socket: %w", err)
	}
	if verbose, _ := cmd.Flags().GetBool("verbose"); verbose {
		// An agent that is older, or not sshush's, keeps none it would tell of.
		constraints, _ := session.KeyConstraints()
		meta, _ := session.KeyMeta()
		return listVerboseTo(keys, constraints, meta, os.Stdout)
	}
	return ListKeysSnapshotTo(keys, os.Stdout)
}

// listVerboseTo writes keys to w, and under each what its certificate says or
// where it may be used, and its details.
func listVerboseTo(keys []*sshagent.Key, constraints map[string][]string, meta map[string]agent.KeyMeta, w io.Writer) error {
	if len(keys) == 0 {
		return ListKeysSnapshotTo(keys, w)
	}
	out := style.NewOutput()
	for _, key := range keys {
		fp := agent.KeyFingerprint(key)
		out.Add(style.Highlight(fmt.Sprintf("%s  %s  %s", key.Type(), fp, key.Comment)))
		if cert := agent.CertOf(key); cert != nil {
			for _, line := range agent.CertLines(cert, time.Now()) {
				out.Add("    " + line)
			}
		} else {
			for _, line := range metaLines(meta, fp) {
				out.Add("    " + line)
			}
		}
		if to := constraints[fp]; len(to) > 0 {
			out.Add("    Only for: " + strings.Join(to, ", "))
		}
	}
	out.PrintTo(w)
	return nil
}
