package sshushd

import (
	"bytes"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/approval"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/quickunlock"
	"github.com/ollykeran/sshush/internal/quickunlock/quickunlocktest"
	"github.com/ollykeran/sshush/internal/vault"
)

func lockFixture(t *testing.T) (*vault.VaultAgent, *vault.VaultStore, agent.EventSink, []byte) {
	t.Helper()
	store, err := vault.Open(filepath.Join(t.TempDir(), "vault.json"))
	if err != nil {
		t.Fatal(err)
	}
	pass := []byte("a passphrase")
	if err := vault.Init(store, pass); err != nil {
		t.Fatal(err)
	}
	return vault.NewVaultAgent(store), store, audit.New(audit.Options{Level: "info"}, nil), pass
}

func opsOf(sink agent.EventSink) (ops []string) {
	for _, e := range sink.Since(0, 0).Events {
		ops = append(ops, e.Op+" "+e.Detail)
	}
	return ops
}

func TestAutoLockedVault(t *testing.T) {
	va, _, sink, pass := lockFixture(t)
	a := newAutoLocked(va, approval.New(approval.Options{}), sink, nil)
	a.Lock("it is locked already")
	if _, ok := a.UnlockedSince(); ok {
		t.Error("unlocked before it was")
	}
	if err := va.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if since, ok := a.UnlockedSince(); !ok || time.Since(since) > time.Minute {
		t.Errorf("unlocked since %v, %v", since, ok)
	}
	a.Lock("the session locks")
	if _, ok := a.UnlockedSince(); ok {
		t.Error("not locked")
	}
	if got := opsOf(sink); !slices.Equal(got, []string{"lock the session locks"}) {
		t.Errorf("recorded %q", got)
	}
}

// A keys-mode agent has nothing to lock with, and must not be left so that
// nothing unlocks it.
func TestAutoLockedKeys(t *testing.T) {
	_, _, sink, _ := lockFixture(t)
	k := agent.NewKeysAgent(nil, "", nil)
	a := newAutoLocked(k, approval.New(approval.Options{}), sink, nil)
	a.Left()
	a.Lock("the session locks")
	if _, ok := a.UnlockedSince(); ok {
		t.Error("says it was unlocked")
	}
	if err := k.Unlock(nil); err == nil || err.Error() != "agent: not locked" {
		t.Errorf("it was locked: %v", err)
	}
}

func TestUnlockAtSignIn(t *testing.T) {
	for _, tc := range []struct {
		method quickunlock.Method
		stale  bool
		want   bool
	}{{quickunlock.SignIn, false, true}, {quickunlock.SignIn, true, false}, {quickunlock.Hello, false, false}} {
		va, store, sink, pass := lockFixture(t)
		d := quickunlocktest.New()
		e, key, err := quickunlock.Enroll(d, tc.method, vault.ID(store))
		if err != nil {
			t.Fatal(err)
		}
		k, err := vault.WrapMasterKey(store, vault.Credential{Passphrase: pass}, key)
		if err != nil {
			t.Fatal(err)
		}
		e.Wrapped = k.Wrapped
		if tc.stale {
			e.VaultID = []byte("another vault")
		}
		cfg := config.Config{Dir: t.TempDir()}
		if err := e.Save(quickunlock.File(cfg.Dir)); err != nil {
			t.Fatal(err)
		}
		d.Asked = 0
		var out bytes.Buffer
		unlockAtSignIn(va, store, cfg, sink, d, &out)
		if _, got := va.UnlockedSince(); got != tc.want || d.Asked != 0 || out.Len() != 0 {
			t.Errorf("%+v: unlocked %v, asked %d times, said %q", tc, got, d.Asked, out.String())
		}
		if tc.want && !slices.Equal(opsOf(sink), []string{"unlock automatically at sign-in"}) {
			t.Errorf("recorded %q", opsOf(sink))
		}
	}
	// With nothing kept it does nothing, and says nothing.
	va, store, sink, _ := lockFixture(t)
	var out bytes.Buffer
	unlockAtSignIn(va, store, config.Config{Dir: t.TempDir()}, sink, quickunlocktest.New(), &out)
	if _, ok := va.UnlockedSince(); ok || out.Len() != 0 {
		t.Errorf("unlocked %v, said %q", ok, out.String())
	}
}

func TestLockPolicy(t *testing.T) {
	got := LockPolicy(config.LockConfig{OnSleep: true, IdleMinutes: 15, MaxUnlocked: time.Hour})
	if want := (agent.LockPolicy{OnSleep: true, Idle: 15 * time.Minute, MaxUnlocked: time.Hour}); got != want {
		t.Errorf("got %v", got)
	}
}
