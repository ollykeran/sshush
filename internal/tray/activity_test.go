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

func TestActivityFuzzyFilter(t *testing.T) {
	e := signed("git.exe", "work-laptop", time.Now())
	e.HostName = "github.com"
	for filter, want := range map[string]bool{
		"":             true,
		"gt":           true,  // git.exe
		"sgn":          true,  // Sign
		"wrklp":        true,  // work-laptop
		"ghub sgn":     true,  // every word, each anywhere
		"GITHUB":       true,  // case is not minded
		`c:\git`:       true,  // the program's path
		"tig":          false, // letters out of order
		"sgn nowhere":  false,
		"gitwork":      false, // one word is within one column, not across two
		"laptop.exe":   false,
		"failed":       false,
		"wsl":          false,
		"SHA256:work-": true,  // the fingerprint
		"s256":         false, // but not loosely: a fingerprint has nearly any letters
		"cgte":         false, // nor the path
	} {
		if got := activityMatches(e, filter); got != want {
			t.Errorf("%q matches: %v, want %v", filter, got, want)
		}
	}
}

func TestSortActivity(t *testing.T) {
	now := time.Now()
	newestFirst := []agent.Event{
		signed("ssh.exe", "b", now.Add(3*time.Second)),
		signed("git.exe", "a", now.Add(2*time.Second)),
		signed("Git.exe", "c", now.Add(time.Second)),
		signed("ssh.exe", "a", now),
	}
	keys := func(o listOrder) string {
		events := append([]agent.Event(nil), newestFirst...)
		sortActivity(events, o)
		var b strings.Builder
		for _, e := range events {
			b.WriteString(e.KeyComment)
		}
		return b.String()
	}
	for _, tc := range []struct {
		o    listOrder
		want string
	}{
		{activityNewest, "baca"},
		{listOrder{0, false}, "acab"},
		{listOrder{1, false}, "acba"}, // git and Git together, ties newest first
		{listOrder{1, true}, "baac"},
		{listOrder{3, false}, "aabc"},
		{listOrder{3, true}, "cbaa"},
	} {
		if got := keys(tc.o); got != tc.want {
			t.Errorf("%+v: %s, want %s", tc.o, got, tc.want)
		}
	}
	o := activityNewest
	if o = o.activityClicked(0); o != (listOrder{0, false}) {
		t.Errorf("Time again: %+v", o)
	}
	if o = o.activityClicked(3); o != (listOrder{3, false}) {
		t.Errorf("Key: %+v", o)
	}
	if o = o.activityClicked(3); o != (listOrder{3, true}) {
		t.Errorf("Key again: %+v", o)
	}
	if o = o.activityClicked(0); o != activityNewest {
		t.Errorf("back to Time: %+v", o)
	}
}
