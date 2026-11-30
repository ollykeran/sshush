package tray

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/approval"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/watch"
)

// watchAgain is how long until an agent that cannot be watched is asked again
// whether it can: it may have been restarted as one that can.
const watchAgain = 30 * time.Second

// agentWatch follows the agent. Its fields belong to the one goroutine that
// takes the log's pages at a time.
type agentWatch struct {
	t       *tray
	reducer watchReducer
	notify  notifier
	log     audit.Cursor
}

// watchAgent follows the agent for as long as the tray runs: over one
// connection where the agent can be watched, else its log and its approvals
// each over one of their own.
func (t *tray) watchAgent() {
	t.notify = decodeNotifyPolicy(loadSetting(notifyPolicyValue))
	a := &agentWatch{t: t, notify: notifier{started: time.Now()}}
	go func() {
		for {
			_ = watch.Follow(context.Background(), watch.Options{
				SocketPath: func() string { return t.environment().SocketPath },
				Approvals:  true,
				Connected: func(on bool) {
					t.watched.Store(on)
					if !on {
						t.takeApprovals(agent.ApprovalState{})
					}
					t.refresh()
				},
				Each: a.page,
			})
			a.unwatched()
		}
	}()
}

// page does what there is to do about a page of events.
func (a *agentWatch) page(s *agent.Session, p agent.WatchPage) error {
	w := a.reducer.work(p, time.Now(), a.t.notifyPolicy().CertExpiry)
	if w.Refresh {
		a.t.refresh()
		notifyMainWindow()
	}
	if w.Activity {
		seq := a.log.Seq
		if p.Resync {
			seq = 0 // it may have restarted, and its numbers with it
		}
		events, err := s.Events(seq, 0)
		switch {
		case audit.Unavailable(err):
			a.t.activity.fail(err)
			notifyActivity()
		case err != nil:
			return err
		default:
			a.activity(a.log.Take(events))
		}
	}
	if w.Approvals {
		state, err := s.Approvals(0, 0)
		switch {
		case approval.Unavailable(err):
		case err != nil:
			return err
		default:
			a.t.takeApprovals(state)
		}
	}
	for _, text := range w.Toasts {
		showToast(text)
	}
	return nil
}

// activity takes a page of the agent's log.
func (a *agentWatch) activity(page agent.EventPage) {
	t := a.t
	t.activity.add(page)
	if t.notifyPolicy().MarkedOnly && slices.ContainsFunc(page.Events, func(e agent.Event) bool { return e.Op == agent.EventSign }) {
		t.learnMarks()
	}
	hosts := false
	for _, e := range page.Events {
		if text := a.notify.text(e, t.notifyPolicy()); text != "" {
			showToast(text)
		}
		if e.Op == agent.EventSign && e.Result == agent.ResultOK && !e.Time.Before(a.notify.started) {
			t.flash()
		}
		hosts = hosts || e.HostName != ""
	}
	if hosts {
		t.connectChanged()
	}
	notifyActivity()
}

// unwatched follows an agent that cannot be watched, until it can.
func (a *agentWatch) unwatched() {
	ctx, cancel := context.WithCancel(context.Background())
	socketPath := func() string { return a.t.environment().SocketPath }
	var wg sync.WaitGroup
	wg.Go(func() {
		for ctx.Err() == nil {
			err := audit.Follow(ctx, socketPath, a.log.Run, a.log.Seq, func(page agent.EventPage) {
				a.log = audit.Cursor{Run: page.Run, Seq: page.Last}
				a.activity(page)
			})
			if err == nil {
				return
			}
			a.t.activity.fail(err)
			notifyActivity()
			select {
			case <-ctx.Done():
			case <-time.After(watchAgain):
			}
		}
	})
	wg.Go(func() { approval.Follow(ctx, socketPath, a.t.takeApprovals) })
	wg.Go(func() { a.t.watchCertificates(ctx) })
	for !watch.Supported(socketPath()) {
		time.Sleep(watchAgain)
	}
	cancel()
	wg.Wait()
}
