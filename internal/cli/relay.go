package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/bridge"
	"github.com/ollykeran/sshush/internal/hvsock"
	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/transport"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/version"
	"github.com/spf13/cobra"
)

func newRelayCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "relay",
		Short: "Connect stdin and stdout to the running agent",
		Long: "Carry the SSH agent protocol between stdin/stdout and the running agent's socket (on Windows, its named pipe).\n\n" +
			"This is the Windows half of using one agent from WSL: with [agent].type = \"windows\" in the distro's config, " +
			"the sshush there runs 'sshush.exe relay --mux' once for every connection to its own socket, or 'sshush.exe relay' for each. It is run by sshush, not typed: " +
			"it prints nothing on success, and exits when either end closes.",
		Args: cobra.NoArgs,
		RunE: runRelay,
	}
	cmd.Flags().Bool("client-info", false, "read a line saying who the connection is for, for the agent's log, before the protocol")
	cmd.Flags().Bool("mux", false, "carry many connections, in the protocol the sshush in WSL speaks")
	cmd.Flags().Bool("hvsock-info", false, "print how to reach the agent's Hyper-V socket, secret included, and exit")
	cmd.MarkFlagsMutuallyExclusive("mux", "hvsock-info", "client-info")
	return cmd
}

func runRelay(cmd *cobra.Command, _ []string) error {
	socketPath, err := getSocketPath(configFrom(cmd))
	if err != nil {
		return style.NewOutput().Error("failed to get socket path").AsError()
	}
	if asked, _ := cmd.Flags().GetBool("hvsock-info"); asked {
		return printHvsockInfo(cmd.OutOrStdout(), socketPath)
	}
	if mux, _ := cmd.Flags().GetBool("mux"); mux {
		return relayMux(socketPath, stdio{os.Stdin, os.Stdout})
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
	conn, err := dialForRelay(socketPath, client)
	if err != nil {
		// Stdout is the protocol stream, so this goes to stderr like every
		// other error, where the far side can pick it up to explain itself.
		return err
	}
	defer conn.Close()
	bridge.Relay(conn, in, out)
	return nil
}

// dialForRelay connects to the agent at socketPath and tells it the connection
// is client's.
func dialForRelay(socketPath string, client agent.Client) (net.Conn, error) {
	conn, err := transport.Dial(socketPath)
	if err != nil {
		return nil, style.NewOutput().
			Error("no agent is running at " + utils.DisplayPath(socketPath)).
			Info("Start it with 'sshush start'.").
			AsError()
	}
	if err := agent.AnnounceClient(conn, client); err != nil {
		_ = conn.Close()
		return nil, style.NewOutput().Error("the agent at " + utils.DisplayPath(socketPath) + " did not answer: " + err.Error()).AsError()
	}
	return conn, nil
}

// stdio is a relay's stdin and stdout as one stream.
type stdio struct{ in, out *os.File }

func (s stdio) Read(p []byte) (int, error)  { return s.in.Read(p) }
func (s stdio) Write(p []byte) (int, error) { return s.out.Write(p) }
func (s stdio) Close() error                { return errors.Join(s.out.Close(), s.in.Close()) }

// relayMux connects each connection carried on rwc to the agent at socketPath,
// until rwc ends.
func relayMux(socketPath string, rwc io.ReadWriteCloser) error {
	err := bridge.ServeMux(rwc, bridge.Hello{Version: version.Version}, func(c agent.Client) (io.ReadWriteCloser, error) {
		c.Via = agent.ViaWSL
		conn, err := dialForRelay(socketPath, c)
		if err != nil {
			return nil, err
		}
		return conn, nil
	})
	if err != nil {
		return style.NewOutput().Error(err.Error()).AsError()
	}
	return nil
}

// printHvsockInfo prints how to reach the Hyper-V socket of the agent that
// serves socketPath. Whoever runs this can use the agent as it is.
func printHvsockInfo(w io.Writer, socketPath string) error {
	if abs, err := transport.Abs(socketPath); err == nil {
		socketPath = abs
	}
	info, err := hvsock.ReadInfo(hvsock.InfoPath(platform.RuntimeDataDir()), socketPath)
	if err != nil {
		return style.NewOutput().Error("the agent has no Hyper-V socket: " + err.Error()).AsError()
	}
	return json.NewEncoder(w).Encode(info)
}
