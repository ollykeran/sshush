package tray

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
)

func signed(app, key string, at time.Time) agent.Event {
	return agent.Event{Time: at, Op: agent.EventSign, Result: agent.ResultOK, KeyFP: "SHA256:" + key, KeyComment: key,
		Client: agent.Client{Via: agent.ViaPipe, Exe: `C:\Git\` + app}}
}

func TestActivityRow(t *testing.T) {
	e := signed("git.exe", "work", time.Now())
	row := activityRow(e)
	if len(row) != len(activityColumns) || row[activityAppColumn] != "git.exe" || row[3] != "work" || row[5] != "OK" {
		t.Errorf("row %q", row)
	}
	e.Result, e.Err = agent.ResultFailed, "agent: locked"
	if row := activityRow(e); row[5] != "Failed: locked" {
		t.Errorf("failed row %q", row)
	}
}

func TestActivityLog(t *testing.T) {
	var l activityLog
	now := time.Now()
	if _, s := l.matching(""); !strings.HasPrefix(s, "Nothing recorded") {
		t.Errorf("empty: %q", s)
	}
	l.add(agent.EventPage{Events: []agent.Event{signed("git.exe", "work", now), signed("ssh.exe", "home", now)}})
	if got, _ := l.matching(""); len(got) != 2 || got[0].KeyComment != "home" {
		t.Errorf("not newest first: %+v", got)
	}
	if got, _ := l.matching("SIGN work"); len(got) != 1 || got[0].KeyComment != "work" {
		t.Errorf("filtered: %+v", got)
	}
	if got, s := l.matching("nowhere"); len(got) != 0 || s != "Nothing matches the filter." {
		t.Errorf("no match: %+v %q", got, s)
	}
	for range activityMax + 5 {
		l.add(agent.EventPage{Events: []agent.Event{signed("a", "b", now)}})
	}
	if got, _ := l.matching(""); len(got) != activityMax {
		t.Errorf("kept %d", len(got))
	}
	l.add(agent.EventPage{Level: "off"})
	if _, s := l.matching(""); !strings.Contains(s, "log is off") || l.recording() != "off" {
		t.Errorf("off: %q", s)
	}
	l.fail(errors.New("x"))
	if _, s := l.matching(""); !strings.Contains(s, "gives no log") {
		t.Errorf("failed: %q", s)
	}
}

func TestNotifyPolicyRoundTrip(t *testing.T) {
	for _, p := range []NotifyPolicy{
		{Marked: map[string]bool{}},
		{On: true, Marked: map[string]bool{}},
		{On: true, MarkedOnly: true, Marked: map[string]bool{"SHA256:a": true, "SHA256:b": true}},
	} {
		if got := decodeNotifyPolicy(p.encode()); !reflect.DeepEqual(got, p) {
			t.Errorf("got %+v, want %+v", got, p)
		}
	}
	for _, b := range []string{"", "x", "1", "1111"} {
		if p := decodeNotifyPolicy([]byte(b)); p.On || len(p.Marked) != 0 {
			t.Errorf("%q: %+v", b, p)
		}
	}
	p := NotifyPolicy{}.toggled("a")
	if q := p.toggled("a"); !p.Marked["a"] || q.Marked["a"] {
		t.Errorf("toggled %+v, %+v", p, q)
	}
}

func TestNotifier(t *testing.T) {
	start := time.Now()
	n := notifier{started: start}
	on := NotifyPolicy{On: true}
	marked := NotifyPolicy{On: true, MarkedOnly: true, Marked: map[string]bool{"SHA256:work": true}}
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }

	failed, locked := signed("git.exe", "work", at(1)), signed("git.exe", "work", at(1))
	failed.Result, locked.Op = agent.ResultFailed, agent.EventLock
	for _, tc := range []struct {
		name string
		e    agent.Event
		p    NotifyPolicy
		want string
	}{
		{"off", signed("git.exe", "work", at(1)), NotifyPolicy{}, ""},
		{"history", signed("git.exe", "work", at(-1)), on, ""},
		{"failed", failed, on, ""},
		{"not a signature", locked, on, ""},
		{"not marked", signed("git.exe", "home", at(1)), marked, ""},
		{"marked", signed("git.exe", "work", at(1)), marked, "work used by git.exe"},
		{"again at once", signed("git.exe", "work", at(2)), on, ""},
		{"another key", signed("git.exe", "home", at(2)), on, "home used by git.exe"},
		{"again later", signed("git.exe", "work", at(20)), on, "work used by git.exe"},
	} {
		if got := n.text(tc.e, tc.p); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestExtensionsHaveLabels(t *testing.T) {
	for _, name := range agent.ExtensionNames() {
		e := agent.Event{Op: agent.EventExtension, Detail: name}
		if got := requestLabel(e); got == name {
			t.Errorf("%s has no label", name)
		}
		if !activityMatches(e, name) {
			t.Errorf("%s cannot be found by its name", name)
		}
	}
	if got := requestLabel(agent.Event{Op: agent.EventCertExpired}); got == agent.EventCertExpired {
		t.Errorf("%s has no label", got)
	}
}
