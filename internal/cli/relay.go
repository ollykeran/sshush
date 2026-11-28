package cli

import (
	"bufio"
	"io"
	"os"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/bridge"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/transport"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/spf13/cobra"
)

func newRelayCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "relay",
		Short: "Connect stdin and stdout to the running agent",
		Long: "Carry the SSH agent protocol between stdin/stdout and the running agent's socket (on Windows, its named pipe).\n\n" +
			"This is the Windows half of using one agent from WSL: with [agent].type = \"windows\" in the distro's config, " +
			"the sshush there runs 'sshush.exe relay' for each connection to its own socket. It is run by sshush, not typed: " +
			"it prints nothing on success, and exits when either end closes.",
		Args: cobra.NoArgs,
		RunE: runRelay,
	}
	cmd.Flags().Bool("client-info", false, "read a line saying who the connection is for, for the agent's log, before the protocol")
	return cmd
}

func runRelay(cmd *cobra.Command, _ []string) error {
	socketPath, err := getSocketPath(configFrom(cmd))
	if err != nil {
		return style.NewOutput().Error("failed to get socket path").AsError()
	}
	// Even a relay that is not told whose connection it carries says that it is
	// one: otherwise what comes through it, from a host the agent in WSL is
	// forwarded to, say, would look like sshush itself asking.
	client := agent.Client{Via: agent.ViaWSL}
	in := bufio.NewReader(os.Stdin)
	if told, _ := cmd.Flags().GetBool("client-info"); told {
		if client, err = bridge.ReadClientInfo(in); err != nil {
			return style.NewOutput().Error(err.Error()).AsError()
		}
	}
	return relayAgent(socketPath, client, in, os.Stdout)
}

// relayAgent connects in and out to the agent at socketPath until either end
// is done, telling the agent they are client's.
func relayAgent(socketPath string, client agent.Client, in io.Reader, out io.Writer) error {
	conn, err := transport.Dial(socketPath)
	if err != nil {
		// Stdout is the protocol stream, so this goes to stderr like every
		// other error, where the far side can pick it up to explain itself.
		return style.NewOutput().
			Error("no agent is running at " + utils.DisplayPath(socketPath)).
			Info("Start it with 'sshush start'.").
			AsError()
	}
	defer conn.Close()
	if err := agent.AnnounceClient(conn, client); err != nil {
		return style.NewOutput().Error("the agent at " + utils.DisplayPath(socketPath) + " did not answer: " + err.Error()).AsError()
	}
	bridge.Relay(conn, in, out)
	return nil
}
