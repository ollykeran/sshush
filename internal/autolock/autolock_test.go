package autolock

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
)

type fakeTarget struct {
	left  int
	locks []string
	since time.Time
}

func (t *fakeTarget) Left()           { t.left++ }
func (t *fakeTarget) Lock(why string) { t.locks = append(t.locks, why); t.since = time.Time{} }
func (t *fakeTarget) UnlockedSince() (time.Time, bool) {
	return t.since, !t.since.IsZero()
}

type fakeSource struct{ idle time.Duration }

func (s *fakeSource) Watch(context.Context, func(Event)) error { return errors.New("cannot") }
func (s *fakeSource) Idle() time.Duration                      { return s.idle }

func TestEvents(t *testing.T) {
	for _, tc := range []struct {
		policy agent.LockPolicy
		event  Event
		locks  int
	}{
		{agent.LockPolicy{}, SessionLock, 0},
		{agent.LockPolicy{}, Suspend, 0},
		{agent.LockPolicy{OnSessionLock: true}, SessionLock, 1},
		{agent.LockPolicy{OnSessionLock: true}, Suspend, 0},
		{agent.LockPolicy{OnSleep: true}, Suspend, 1},
		{agent.LockPolicy{OnSleep: true}, SessionLock, 0},
	} {
		target := &fakeTarget{}
		New(tc.policy, target, &fakeSource{}).event(tc.event)
		if len(target.locks) != tc.locks || target.left != 1 {
			t.Errorf("%v, %v: locked %d times, left %d", tc.policy, tc.event, len(target.locks), target.left)
		}
	}
}

func TestMaxUnlocked(t *testing.T) {
	now := time.Now()
	for since, want := range map[time.Duration]int{-time.Hour: 0, -12 * time.Hour: 1, time.Hour: 1} {
		target := &fakeTarget{since: now.Add(since).Round(0)}
		w := New(agent.LockPolicy{MaxUnlocked: 12 * time.Hour}, target, &fakeSource{})
		w.tick(now)
		w.tick(now)
		if len(target.locks) != want {
			t.Errorf("unlocked at %v: locked %v", since, target.locks)
		}
	}
	target := &fakeTarget{since: now.Add(-1000 * time.Hour)}
	New(agent.LockPolicy{}, target, &fakeSource{}).tick(now)
	if len(target.locks) != 0 {
		t.Error("locked with no limit")
	}
}

func TestIdle(t *testing.T) {
	target, source := &fakeTarget{}, &fakeSource{}
	w := New(agent.LockPolicy{}, target, source)
	source.idle = time.Hour
	w.tick(time.Now())
	if len(target.locks) != 0 {
		t.Fatal("locked with idle locking off")
	}
	w.SetPolicy(agent.LockPolicy{Idle: 15 * time.Minute})
	var got []bool
	for _, idle := range []time.Duration{
		time.Minute,
		14 * time.Minute,
		15 * time.Minute, // the limit is reached
		20 * time.Minute, // still idle: once is enough
		time.Second,      // someone is back
		16 * time.Minute, // and gone again
	} {
		before := len(target.locks)
		source.idle = idle
		w.tick(time.Now())
		got = append(got, len(target.locks) > before)
	}
	if want := []bool{false, false, true, false, false, true}; !slices.Equal(got, want) {
		t.Errorf("locked %v, want %v", got, want)
	}
	if target.left != 2 {
		t.Errorf("left %d times, want 2", target.left)
	}
}

// A policy set while it runs holds from then on, and a source that fails is
// reported without stopping the time limits.
func TestRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	w := New(agent.LockPolicy{}, &fakeTarget{}, &fakeSource{})
	failed := make(chan error, 1)
	stopped := make(chan struct{})
	go func() { defer close(stopped); w.Run(ctx, func(err error) { failed <- err }) }()
	if err := <-failed; err == nil {
		t.Error("no error")
	}
	p := agent.LockPolicy{OnSleep: true}
	w.SetPolicy(p)
	if w.Policy() != p {
		t.Errorf("policy %v", w.Policy())
	}
	cancel()
	<-stopped
}

// Watching the real session starts without an error, and stops.
func TestNewSource(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := NewSource()
	done := make(chan error, 1)
	go func() { done <- s.Watch(ctx, func(Event) {}) }()
	time.Sleep(200 * time.Millisecond)
	t.Logf("idle %v", s.Idle())
	if s.Idle() < 0 {
		t.Error("negative idle time")
	}
	cancel()
	select {
	case err := <-done:
		t.Logf("watch: %v", err) // a machine with no session to watch says so
	case <-time.After(5 * time.Second):
		t.Fatal("did not stop")
	}
}

func TestIoregParsing(t *testing.T) {
	const locked = `  "IOConsoleUsers" = ({"kCGSSessionUserNameKey"="me","CGSSessionScreenIsLocked"=Yes,"kCGSSessionOnConsoleKey"=Yes})`
	if !screenLocked(locked) || screenLocked(`"IOConsoleUsers" = ({"kCGSSessionOnConsoleKey"=Yes})`) || screenLocked("") {
		t.Error("screenLocked")
	}
	if d := hidIdle("    | |   \"HIDIdleTime\" = 61000000000\n"); d != 61*time.Second {
		t.Errorf("hidIdle: %v", d)
	}
	if hidIdle("nothing") != 0 {
		t.Error("idle where nothing says so")
	}
}
