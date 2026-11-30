package approval

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
)

// Program names c for people, with what started it: "git.exe ← Code.exe".
// What the client chose of it has its control characters escaped.
func Program(c agent.Client) string {
	name := "an unknown program"
	if chain := c.Chain(); len(chain) > 0 {
		name = audit.Clean(strings.Join(chain, " ← "))
	}
	switch c.Via {
	case agent.ViaWSL:
		name += " (" + strings.TrimPrefix(audit.Clean(c.Remote)+" · WSL", " · ") + ")"
	case agent.ViaForwarded:
		name += " (forwarded)"
	}
	return name
}

// KeyName names a key: its comment, else its fingerprint.
func KeyName(comment, fp string) string {
	if comment != "" {
		return audit.Clean(comment)
	}
	return audit.Clean(fp)
}

// Field is one fact about a request. Value comes from outside, so what shows
// it has to keep it apart from the labels: padded with spaces, it can wrap into
// what looks like a line of its own.
type Field struct{ Label, Value string }

// Fields describes r for people: first what is asked for, then who asks.
func Fields(r agent.ApprovalRequest) []Field {
	fields := []Field{{"Key", KeyName(r.KeyComment, r.KeyFP)}}
	add := func(label, value string) {
		if value != "" {
			fields = append(fields, Field{label, audit.Clean(value)})
		}
	}
	if r.KeyComment != "" {
		add("Fingerprint", r.KeyFP)
	}
	add("For", r.HostName)
	add("Host key", r.Host)
	if r.Via == agent.ViaForwarded {
		add("Forwarded to host", r.Remote)
	}
	fields = append(fields, Field{"Program", Program(r.Client)})
	add("Path", r.Exe)
	return fields
}

// Lines is Fields, a line each.
func Lines(r agent.ApprovalRequest) []string {
	var lines []string
	for _, f := range Fields(r) {
		lines = append(lines, f.Label+": "+f.Value)
	}
	return lines
}

// GrantLine describes g for people, in one line.
func GrantLine(g agent.Grant) string {
	who := Program(g.Client)
	if g.AllApps {
		who = "every program on this machine"
	}
	until := "until a lock, user switch or sleep"
	if !g.Expires.IsZero() {
		until = "until " + g.Expires.Local().Format("15:04") + ", or a lock, user switch or sleep before then"
	}
	return KeyName(g.KeyComment, g.KeyFP) + "  " + who + "  " + until
}

// followWait is how long one request of Follow's waits. The agent takes a
// front end that has gone to be listening for as long as that.
const followWait = 10 * time.Second

// retryInterval is how long Follow waits for an agent that does not answer.
const retryInterval = time.Second

// Unavailable reports whether err means the agent never asks for approval, or
// not through this program.
func Unavailable(err error) bool {
	return errors.Is(err, agent.ErrOpUnknown) || errors.Is(err, agent.ErrOpUnsupported) || errors.Is(err, agent.ErrRefused)
}

// Follow calls each with the state of the agent at socketPath, at first and
// whenever it changes, until ctx is done. An agent that does not answer, or
// never asks, is tried again.
func Follow(ctx context.Context, socketPath func() string, each func(agent.ApprovalState)) {
	for ctx.Err() == nil {
		retry := retryInterval
		if Unavailable(followOne(ctx, socketPath(), each)) {
			retry = 30 * time.Second
		}
		select {
		case <-ctx.Done():
		case <-time.After(retry):
		}
	}
}

func followOne(ctx context.Context, socketPath string, each func(agent.ApprovalState)) error {
	s, err := agent.Open(socketPath)
	if err != nil {
		each(agent.ApprovalState{})
		return err
	}
	defer s.Close()
	stop := context.AfterFunc(ctx, func() { _ = s.Close() })
	defer stop()
	var last uint64
	for {
		state, err := s.Approvals(last, followWait)
		if err != nil {
			if ctx.Err() == nil {
				each(agent.ApprovalState{})
			}
			return err
		}
		if state.Version != last && ctx.Err() == nil {
			each(state)
		}
		last = state.Version
	}
}

// Answer answers a request to the agent at socketPath.
func Answer(socketPath string, a agent.ApprovalAnswer) error {
	s, err := agent.Open(socketPath)
	if err != nil {
		return err
	}
	defer s.Close()
	return s.Approve(a)
}
