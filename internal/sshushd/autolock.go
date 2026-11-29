package sshushd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/autolock"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/quickunlock"
	"github.com/ollykeran/sshush/internal/vault"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// LockPolicy is [lock] as the agent takes it.
func LockPolicy(c config.LockConfig) agent.LockPolicy {
	return agent.LockPolicy{
		OnSessionLock: c.OnSessionLock,
		OnSleep:       c.OnSleep,
		Idle:          time.Duration(c.IdleMinutes) * time.Minute,
		MaxUnlocked:   c.MaxUnlocked,
	}
}

// autoLocked is the agent as package autolock locks it. A keys-mode agent has
// no passphrase to be unlocked with again, so only what it was allowed to do
// is forgotten.
type autoLocked struct {
	vault    *vault.VaultAgent // nil in keys mode
	approver agent.Approver
	sink     agent.EventSink
	hub      *agent.Hub
}

func newAutoLocked(ext sshagent.ExtendedAgent, approver agent.Approver, sink agent.EventSink, hub *agent.Hub) *autoLocked {
	va, _ := ext.(*vault.VaultAgent)
	return &autoLocked{vault: va, approver: approver, sink: sink, hub: hub}
}

func (a *autoLocked) Left() { a.approver.Revoke("") }

func (a *autoLocked) Lock(why string) {
	if a.vault == nil {
		a.approver.Revoke("")
		return
	}
	start := time.Now()
	if a.vault.Lock(nil) != nil {
		return // it is locked already
	}
	a.approver.Locked()
	a.hub.Notify(agent.WatchState)
	recordOwn(a.sink, start, agent.EventLock, why)
}

func (a *autoLocked) UnlockedSince() (time.Time, bool) {
	if a.vault == nil {
		return time.Time{}, false
	}
	return a.vault.UnlockedSince()
}

// recordOwn records what the daemon did of its own accord.
func recordOwn(sink agent.EventSink, start time.Time, op, why string) {
	exe, _ := os.Executable()
	sink.Record(agent.Event{
		Time: start, Duration: time.Since(start), Op: op, Detail: why, Result: agent.ResultOK,
		Client: agent.Client{PID: uint32(os.Getpid()), Exe: exe},
	})
}

// watchLocks locks the agent as [lock] says, until ctx is done, and returns
// what answers for the policy.
func watchLocks(ctx context.Context, cfg config.Config, target *autoLocked, w io.Writer) *autolock.Watcher {
	watcher := autolock.New(LockPolicy(cfg.Lock), target, autolock.NewSource())
	go watcher.Run(ctx, func(err error) {
		if cfg.Lock != (config.LockConfig{}) {
			fmt.Fprintf(w, "sshushd: cannot tell when the session locks or the computer sleeps: %v\n", err)
		}
	})
	return watcher
}

// unlockAtSignIn unlocks the vault when the user has asked for that to be done
// without asking them. It never asks them anything.
func unlockAtSignIn(va *vault.VaultAgent, store *vault.VaultStore, cfg config.Config, sink agent.EventSink, d quickunlock.Device, w io.Writer) {
	if cfg.Dir == "" {
		return
	}
	e, err := quickunlock.Load(quickunlock.FileFor(cfg.Dir, cfg.HelloName()))
	if errors.Is(err, quickunlock.ErrNone) {
		return
	}
	if err == nil {
		if e.Method != quickunlock.SignIn || !e.For(vault.ID(store)) {
			return
		}
		start := time.Now()
		var key []byte
		if key, err = e.Key(d); err == nil {
			err = va.UnlockWrapped(key, e.Wrapped)
			clear(key)
		}
		if err == nil {
			recordOwn(sink, start, agent.EventUnlock, "automatically at sign-in")
			return
		}
	}
	fmt.Fprintf(w, "sshushd: could not unlock the vault automatically: %v\n", err)
}
