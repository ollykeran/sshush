// Package autolock locks the agent when its user leaves: when the session
// locks, when the computer goes to sleep, after a spell with no input, or when
// it has been unlocked for long enough. It runs in the daemon, so it holds
// whether or not a front end is running.
package autolock

import (
	"context"
	"sync"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
)

// Event is something that happened at the computer.
type Event int

// The events a [Source] tells of.
const (
	SessionLock Event = iota // the session locked, or was switched away from
	Suspend                  // the computer is about to sleep, or just has
)

func (e Event) String() string {
	if e == Suspend {
		return "the computer sleeps"
	}
	return "the session locks"
}

// Target is what is locked.
type Target interface {
	// Left is called when the user leaves, whatever the policy: what was
	// allowed while they were there no longer is.
	Left()
	// Lock locks the agent, if it can be and is not already. why follows
	// "locked because".
	Lock(why string)
	// UnlockedSince is when the agent was unlocked, by the wall clock, or
	// false while it is locked or cannot be.
	UnlockedSince() (time.Time, bool)
}

// Source watches the computer. It calls event for what happens there, and
// returns when ctx is done or it cannot watch. It may call it from any
// goroutine, and waits for it: a computer about to sleep must be locked first.
type Source interface {
	Watch(ctx context.Context, event func(Event)) error
	// Idle is how long there has been no input, 0 where that is not known.
	Idle() time.Duration
}

// CheckEvery is how often time is looked at: a lock comes at most this much
// after its limit.
const CheckEvery = 20 * time.Second

// Watcher locks a Target as a policy says. It is safe for concurrent use, and
// an [agent.LockPolicer].
type Watcher struct {
	target Target
	source Source

	mu     sync.Mutex
	policy agent.LockPolicy
	idle   idleWatch
	last   time.Time // the last tick
}

// New is a Watcher that does nothing until it is run.
func New(p agent.LockPolicy, t Target, s Source) *Watcher {
	return &Watcher{policy: p, target: t, source: s}
}

// Policy implements [agent.LockPolicer].
func (w *Watcher) Policy() agent.LockPolicy {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.policy
}

// SetPolicy implements [agent.LockPolicer].
func (w *Watcher) SetPolicy(p agent.LockPolicy) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.policy = p
}

// Run watches until ctx is done. failed is told when events cannot be watched
// for; the time limits hold even so.
func (w *Watcher) Run(ctx context.Context, failed func(error)) {
	go func() {
		if err := w.source.Watch(ctx, w.event); err != nil && ctx.Err() == nil {
			failed(err)
		}
	}()
	tick := time.NewTicker(CheckEvery)
	defer tick.Stop()
	w.tick(time.Now())
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			w.tick(time.Now())
		}
	}
}

func (w *Watcher) event(e Event) {
	p := w.Policy()
	w.target.Left()
	if e == SessionLock && p.OnSessionLock || e == Suspend && p.OnSleep {
		w.target.Lock(e.String())
	}
}

// sleptFor is how far the wall clock must have got ahead of the monotonic one
// between two ticks for the computer to have slept.
const sleptFor = 2 * time.Minute

// tick does what is due at now.
func (w *Watcher) tick(now time.Time) {
	w.mu.Lock()
	p, last := w.policy, w.last
	w.last = now
	w.mu.Unlock()

	// Where the monotonic clock stops during sleep, a sleep nothing told of
	// in advance is noticed on waking.
	if !last.IsZero() && now.Round(0).Sub(last.Round(0))-now.Sub(last) > sleptFor {
		w.event(Suspend)
	}
	if since, ok := w.target.UnlockedSince(); ok && p.MaxUnlocked > 0 {
		// A clock set back to before it was unlocked proves nothing: lock.
		if d := now.Round(0).Sub(since); d >= p.MaxUnlocked || d < -time.Minute {
			w.target.Lock("it was unlocked for " + p.MaxUnlocked.String())
		}
	}
	idle := w.source.Idle()
	w.mu.Lock()
	fire := w.idle.check(idle, p.Idle)
	w.mu.Unlock()
	if fire {
		w.target.Left()
		w.target.Lock("there was no input for " + p.Idle.String())
	}
}

// idleWatch decides when time without input locks: once each time the limit
// is passed. Until input comes again it does not fire again, so an agent
// unlocked from elsewhere while the computer sits idle is not locked at once.
type idleWatch struct{ fired bool }

// check takes how long there has been no input and reports whether to lock
// now under limit (0 for never).
func (w *idleWatch) check(idle, limit time.Duration) bool {
	if limit <= 0 || idle < limit {
		w.fired = false
		return false
	}
	if w.fired {
		return false
	}
	w.fired = true
	return true
}
