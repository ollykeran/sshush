// Package watch follows an agent: it holds one connection open, over which the
// agent says when something has happened, and asks for what did over the same
// one.
package watch

import (
	"context"
	"errors"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
)

// How long Follow waits before it tries an agent again that does not answer:
// twice as long each time, from the first of these to the second. Vars so that
// tests need not.
var (
	firstRetry = 250 * time.Millisecond
	lastRetry  = 2 * time.Second
)

// approvalsWait is how long one request waits when it has the agent take this
// program to be asking the user. The agent goes on taking one that has gone to
// be for as long as that.
const approvalsWait = 10 * time.Second

// Unavailable reports whether err means that the agent cannot be watched: it is
// another program's or older than that, or does not let this program.
func Unavailable(err error) bool {
	return errors.Is(err, agent.ErrOpUnknown) || errors.Is(err, agent.ErrOpUnsupported) || errors.Is(err, agent.ErrRefused)
}

// Options are what Follow does.
type Options struct {
	// SocketPath is asked on every connection, so that it may change.
	SocketPath func() string
	// Approvals has the agent take this program to be one that asks the user.
	Approvals bool
	// Connected, when set, is called when the agent has begun to be watched,
	// and when it no longer is.
	Connected func(bool)
	// Each is called with every page, over whose session more can be asked.
	// The first of a connection has Resync set; one with no events says that
	// nothing has happened for a while. An error ends the connection.
	Each func(s *agent.Session, p agent.WatchPage) error
}

// Follow watches the agent until ctx is done, when it returns nil, or until it
// turns out that the agent cannot be watched (see [Unavailable]). It waits for
// one that is not running.
func Follow(ctx context.Context, o Options) error {
	retry := firstRetry
	for ctx.Err() == nil {
		watched, err := followOne(ctx, o)
		if watched && o.Connected != nil {
			o.Connected(false)
		}
		if ctx.Err() != nil {
			break
		}
		if Unavailable(err) {
			return err
		}
		if watched {
			retry = firstRetry
		}
		select {
		case <-ctx.Done():
		case <-time.After(retry):
		}
		retry = min(2*retry, lastRetry)
	}
	return nil
}

// followOne follows over one connection, until it fails.
func followOne(ctx context.Context, o Options) (watched bool, err error) {
	s, err := agent.Open(o.SocketPath())
	if err != nil {
		return false, err
	}
	defer s.Close()
	// The wait is the agent's; closing the connection is what ends it early.
	defer context.AfterFunc(ctx, func() { _ = s.Close() })()

	wait := agent.MaxWatchWait
	if o.Approvals {
		wait = approvalsWait
	}
	var seq uint64
	for {
		page, err := s.Watch(seq, wait, o.Approvals)
		if err != nil {
			return watched, err
		}
		if !watched {
			watched = true
			if o.Connected != nil {
				o.Connected(true)
			}
		}
		seq = page.Seq
		if ctx.Err() != nil {
			return watched, nil
		}
		if err := o.Each(s, page); err != nil {
			// What this one operation is refused says nothing about watching.
			return watched, errors.New(err.Error())
		}
	}
}

// Supported reports whether the agent at socketPath can be watched.
func Supported(socketPath string) bool {
	s, err := agent.Open(socketPath)
	if err != nil {
		return false
	}
	defer s.Close()
	_, err = s.Watch(0, 0, false)
	return err == nil
}

// Next waits for the state of the agent at socketPath to change after event
// seq of run, or for a while if it does not, and returns the number and run to
// ask with next. It is for a caller that cannot have a function called.
func Next(socketPath, run string, seq uint64) (string, uint64, error) {
	s, err := agent.Open(socketPath)
	if err != nil {
		return "", 0, err
	}
	defer s.Close()
	for {
		page, err := s.Watch(seq, agent.MaxWatchWait, false)
		if err != nil {
			return "", 0, err
		}
		if page.Run != run || len(page.Events) == 0 || page.Has(agent.WatchState) {
			return page.Run, page.Seq, nil
		}
		seq = page.Seq // something else happened
	}
}
