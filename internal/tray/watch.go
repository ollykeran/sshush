package tray

import (
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
)

// The tray watches the agent, which says when something has happened. What that
// means for the tray is worked out here, so it is tested on every OS;
// watch_windows.go does it.

// watchWork is what there is to do about a page of events.
type watchWork struct {
	Refresh   bool // the agent's state is to be asked for
	Activity  bool // its log
	Approvals bool // what waits for the user
	Toasts    []string
}

// passphraseEvery is the least time between two notifications of the same key
// needing its passphrase: ssh tries again.
const passphraseEvery = 30 * time.Second

// watchReducer works out watchWork. It remembers what has been said.
type watchReducer struct{ said map[string]time.Time }

// work is what there is to do about p at now. With certs, the user wants to be
// told of certificates about to expire.
func (r *watchReducer) work(p agent.WatchPage, now time.Time, certs bool) watchWork {
	w := watchWork{Refresh: p.Has(agent.WatchState), Activity: p.Has(agent.WatchActivity), Approvals: p.Has(agent.WatchApproval)}
	for _, e := range p.Events {
		name := audit.Clean(e.KeyComment)
		if name == "" {
			name = audit.Clean(e.KeyFP)
		}
		switch e.Kind {
		case agent.WatchPassphrase:
			w.Refresh = true
			if last, ok := r.said[e.KeyFP]; ok && now.Sub(last) < passphraseEvery {
				continue
			}
			if r.said == nil || len(r.said) > activityMax {
				r.said = map[string]time.Time{}
			}
			r.said[e.KeyFP] = now
			w.Toasts = append(w.Toasts, name+" was asked for, and needs its passphrase first. Unlock it on the Keys tab.")
		case agent.WatchTouch:
			w.Toasts = append(w.Toasts, audit.Clean(e.Detail)+" "+name+".")
		case agent.WatchCertExpiring:
			if certs && e.Expires != nil && now.Before(*e.Expires) {
				w.Toasts = append(w.Toasts, "The certificate of "+name+" expires in "+agent.ShortDuration(e.Expires.Sub(now))+".")
			}
		}
	}
	return w
}

// How often the agent is probed. One that is watched says when there is
// something to see, except that a key's lifetime is over.
const (
	pollWatched = 25 * time.Second
	pollActive  = 2 * time.Second
	pollIdle    = 10 * time.Second
	// pollIdleAfter is how long nothing must have changed for pollIdle.
	pollIdleAfter = time.Minute
)

// pollEvery is how long until the next probe, when nothing has changed for
// unchanged.
func pollEvery(watched bool, unchanged time.Duration) time.Duration {
	switch {
	case watched:
		return pollWatched
	case unchanged >= pollIdleAfter:
		return pollIdle
	}
	return pollActive
}
