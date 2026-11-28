package audit

import (
	"context"
	"errors"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
)

// retryInterval is how long Follow waits for an agent that is not answering.
// A var so tests need not.
var retryInterval = time.Second

// Unavailable reports whether err, from [agent.Session.Events], means the
// agent has no log to give, now or later: it is off, the agent is not sshush
// or is older than the log, or it will not give it to this program.
func Unavailable(err error) bool {
	return errors.Is(err, agent.ErrOpUnknown) || errors.Is(err, agent.ErrOpUnsupported) || errors.Is(err, agent.ErrRefused)
}

// Follow calls each with every page of events the agent at socketPath records
// after seq of run, until ctx is done, when it returns nil. On connecting it
// calls each with what page there is, even an empty one. It waits for an
// agent that is not running, and starts over with one that has restarted. It
// returns an error when the agent has no log to follow (see [Unavailable]).
// socketPath is asked on every connection, so that it may change.
func Follow(ctx context.Context, socketPath func() string, run string, seq uint64, each func(agent.EventPage)) error {
	for ctx.Err() == nil {
		err := followOne(ctx, socketPath(), &run, &seq, each)
		if ctx.Err() != nil {
			return nil
		}
		if Unavailable(err) {
			return err
		}
		select {
		case <-ctx.Done():
		case <-time.After(retryInterval):
		}
	}
	return nil
}

// followOne follows over one connection, until it fails.
func followOne(ctx context.Context, socketPath string, run *string, seq *uint64, each func(agent.EventPage)) error {
	s, err := agent.Open(socketPath)
	if err != nil {
		return err
	}
	defer s.Close()
	// The wait is the agent's; closing the connection is what ends it early.
	stop := context.AfterFunc(ctx, func() { _ = s.Close() })
	defer stop()

	// Asked without waiting first, which is what tells a new run from the
	// old: its numbers start again, and may have passed the old one's.
	page, err := s.Events(0, 0)
	for first := true; err == nil; page, err = s.Events(*seq, agent.MaxEventWait) {
		if page.Run != *run {
			*run, *seq = page.Run, 0
		}
		kept := page.Events[:0]
		for _, e := range page.Events {
			if e.Seq > *seq {
				kept = append(kept, e)
			}
		}
		page.Events, *seq = kept, page.Last
		if (len(kept) > 0 || first) && ctx.Err() == nil {
			each(page)
		}
		first = false
	}
	return err
}
