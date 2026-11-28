package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/spf13/cobra"
)

func newLogsCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "logs",
		Short: "Show what the agent was asked to do, and by which program",
		Long: "Print the end of the agent's log: each signature, key added or removed, lock and unlock, with the program " +
			"that asked, the way it reached the agent and how it went. The log is [log].file, or its default. " +
			"With --follow, keep printing events as the running agent records them until interrupted. " +
			"Set [log].level = \"debug\" in config and restart the agent to see every request. " +
			"This is the agent's log; 'sshush server logs' is the SSH server's.",
		Example: "sshush logs -f\nsshush logs --since 1h --via wsl\nsshush logs --key SHA256:AbC --json",
		Args:    argsNoneOrHelp,
		RunE:    runLogs,
	}
	cmd.Flags().BoolP("follow", "f", false, "keep printing events as they are recorded")
	cmd.Flags().IntP("lines", "n", 50, "events to show from the end of the log; 0 shows all of it")
	cmd.Flags().Bool("json", false, "print each event as a line of JSON")
	cmd.Flags().String("since", "", "only events from the last while, such as 30m, 1h or 7d")
	cmd.Flags().String("key", "", "only events about the key with this fingerprint (or the start of it) or comment")
	cmd.Flags().String("via", "", "only requests that came this way: pipe, unix, pageant, cygwin, wsl or forwarded")
	return cmd
}

// logFilter is which events 'sshush logs' shows.
type logFilter struct {
	after time.Time
	key   string
	via   string
}

func (f logFilter) match(e agent.Event) bool {
	if e.Time.Before(f.after) || (f.via != "" && e.Via != f.via) {
		return false
	}
	if f.key == "" {
		return true
	}
	fp := strings.TrimPrefix(e.KeyFP, "SHA256:")
	return (fp != "" && strings.HasPrefix(fp, strings.TrimPrefix(f.key, "SHA256:"))) || e.KeyComment == f.key
}

// parseSince reads --since: a Go duration, or a number of days.
func parseSince(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		if n, err := strconv.ParseUint(days, 10, 16); err == nil {
			return time.Duration(n) * 24 * time.Hour, nil
		}
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("--since %q: want a length of time, such as 30m, 1h or 7d", s)
	}
	return d, nil
}

func logFilterFrom(cmd *cobra.Command) (logFilter, error) {
	var f logFilter
	f.key, _ = cmd.Flags().GetString("key")
	f.via, _ = cmd.Flags().GetString("via")
	switch f.via {
	case "", agent.ViaPipe, agent.ViaUnix, agent.ViaPageant, agent.ViaCygwin, agent.ViaWSL, agent.ViaForwarded:
	default:
		return f, fmt.Errorf("--via %q: want pipe, unix, pageant, cygwin, wsl or forwarded", f.via)
	}
	if s, _ := cmd.Flags().GetString("since"); s != "" {
		d, err := parseSince(s)
		if err != nil {
			return f, err
		}
		f.after = time.Now().Add(-d)
	}
	return f, nil
}

func runLogs(cmd *cobra.Command, _ []string) error {
	cfg := configFrom(cmd)
	if cfg == nil {
		return style.NewOutput().Error("config not loaded").AsError()
	}
	filter, err := logFilterFrom(cmd)
	if err != nil {
		return style.NewOutput().Error(err.Error()).AsError()
	}
	lines, _ := cmd.Flags().GetInt("lines")
	follow, _ := cmd.Flags().GetBool("follow")
	asJSON, _ := cmd.Flags().GetBool("json")
	out := cmd.OutOrStdout()

	socketPath, err := getSocketPath(cfg)
	if err != nil && (follow || !cfg.OwnsAgentKeys()) {
		return style.NewOutput().Error("failed to get socket path").AsError()
	}
	h := logHistory{filter: filter, lines: lines}
	if err := h.load(cfg, socketPath, follow); err != nil {
		return err
	}
	for _, e := range h.events {
		if err := printEvent(out, e, asJSON); err != nil {
			return err
		}
	}
	if !follow {
		return nil
	}
	parent := cmd.Context()
	if parent == nil {
		parent = context.Background()
	}
	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	var writeErr error
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	saidOff := false
	err = audit.Follow(ctx, func() string { return socketPath }, h.run, h.seq, func(page agent.EventPage) {
		if page.Level == audit.LevelOff && !saidOff {
			saidOff = true
			style.NewOutput().Warn("The running agent's log is off ([log].level); waiting for it to be turned on.").PrintErr()
		}
		for _, e := range page.Events {
			if filter.match(e) {
				if writeErr = printEvent(out, e, asJSON); writeErr != nil {
					cancel()
					return
				}
			}
		}
	})
	if writeErr != nil {
		return writeErr
	}
	return logUnavailable(err)
}

// logHistory is the part of the log there is before following it: the last
// events that match, and where in the agent's numbering it ends.
type logHistory struct {
	filter logFilter
	lines  int
	events []agent.Event
	run    string
	seq    uint64
}

func (h *logHistory) add(e agent.Event) {
	h.run, h.seq = e.Run, e.Seq
	if !h.filter.match(e) {
		return
	}
	h.events = append(h.events, e)
	if h.lines > 0 && len(h.events) > h.lines {
		h.events = h.events[1:]
	}
}

// load reads the log file or, for an agent whose file is not here (the Windows
// agent, seen from WSL), what the agent itself remembers.
func (h *logHistory) load(cfg *config.Config, socketPath string, follow bool) error {
	if !cfg.OwnsAgentKeys() {
		s, err := agent.Open(socketPath)
		if err != nil {
			if follow {
				return nil // waited for
			}
			return style.NewOutput().Error("no agent is running at " + utils.DisplayPath(socketPath)).AsError()
		}
		defer s.Close()
		page, err := s.Events(0, 0)
		if audit.Unavailable(err) {
			return logUnavailable(err)
		}
		if err != nil {
			return style.NewOutput().Error("read the agent's log: " + err.Error()).AsError()
		}
		for _, e := range page.Events {
			h.add(e)
		}
		return nil
	}
	path := platform.AgentLogPath(cfg.Log.File)
	err := audit.ReadFile(path, h.add)
	switch {
	case errors.Is(err, os.ErrNotExist) && follow:
		return nil
	case errors.Is(err, os.ErrNotExist):
		out := style.NewOutput().Warn("No agent log at " + utils.DisplayPath(path) + " yet.")
		if cfg.Log.Level == audit.LevelOff {
			return out.Info("It is off: [log].level is \"off\" in config.").AsError()
		}
		return out.Info("The agent creates it when it starts; restart one that is already running.").AsError()
	case err != nil:
		return style.NewOutput().Error("read agent log: " + err.Error()).AsError()
	}
	return nil
}

// logUnavailable explains why the agent will not give its log.
func logUnavailable(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, agent.ErrRefused):
		return style.NewOutput().
			Error("the agent does not show its log here").
			Info("It shows it only to sshush on the machine it runs on (or in its WSL), not to hosts it is forwarded to.").
			AsError()
	default:
		return style.NewOutput().
			Error("the running agent keeps no log").
			Info("It may be off ([log].level), not be sshush's, or be older than the log: restart it with 'sshush stop' and 'sshush start'.").
			AsError()
	}
}

func printEvent(w io.Writer, e agent.Event, asJSON bool) error {
	if asJSON {
		line, err := json.Marshal(e)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "%s\n", line)
		return err
	}
	_, err := fmt.Fprintln(w, audit.Line(e))
	return err
}
