package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/theme"
)

func activityScreen(t *testing.T) (*Skeleton, *ActivityScreen) {
	t.Helper()
	sk := NewTUI("", "none.sock", theme.DefaultTheme(), "keys", "")
	i := sk.findPageIndex("activity")
	sk.width, sk.height = 120, 30
	sk.switchTab(i)
	return sk, sk.pages[i].model.(*ActivityScreen)
}

func TestActivityScreen(t *testing.T) {
	sk, s := activityScreen(t)
	page := agent.EventPage{Run: "a", Last: 3}
	for i := 1; i <= 3; i++ {
		page.Events = append(page.Events, agent.Event{Run: "a", Seq: uint64(i), Time: time.Now(), Op: agent.EventSign,
			KeyComment: fmt.Sprintf("key-%d\x1b[2J", i), Client: agent.Client{Via: agent.ViaWSL, Exe: "/usr/bin/git", Remote: "Ubuntu"}, Result: agent.ResultOK})
	}
	_, cmd := sk.Update(activityMsg{generation: s.generation, page: page})
	if cmd == nil || len(s.events) != 3 || s.events[0].Seq != 3 {
		t.Fatalf("events %+v, asks again %v", s.events, cmd != nil)
	}
	view := s.View().Content
	if !strings.Contains(view, "key-3") || !strings.Contains(view, "git (Ubuntu") || strings.Contains(view, "\x1b[2J") {
		t.Errorf("view:\n%q", view)
	}
	// The same page again adds nothing; another run starts over.
	sk.Update(activityMsg{generation: s.generation, page: page})
	if len(s.events) != 3 {
		t.Errorf("repeated events: %d", len(s.events))
	}
	sk.Update(activityMsg{generation: s.generation, page: agent.EventPage{Run: "b", Last: 1, Events: []agent.Event{{Seq: 1, Op: agent.EventLock}}}})
	if len(s.events) != 1 || s.seq != 1 {
		t.Errorf("after a restart: %+v", s.events)
	}
	// An answer to an earlier visit is dropped, and another tab ends the asking.
	if _, cmd := s.Update(activityMsg{generation: s.generation - 1, page: page}); cmd != nil || len(s.events) != 1 {
		t.Error("a stale answer was taken")
	}
	sk.switchTab(0)
	if _, cmd := sk.Update(activityMsg{generation: s.generation, page: page}); cmd != nil {
		t.Error("goes on asking while another tab is shown")
	}
}

func TestActivityScreen_agentWithNoLog(t *testing.T) {
	sk, s := activityScreen(t)
	if _, cmd := sk.Update(activityMsg{generation: s.generation, err: agent.ErrOpUnknown}); cmd != nil {
		t.Error("asks again an agent that keeps no log")
	}
	if text, isErr := s.StatusTextRaw(); !isErr || !strings.Contains(text, "keeps no log") {
		t.Errorf("status %q", text)
	}
	if _, cmd := sk.Update(activityMsg{generation: s.generation, err: fmt.Errorf("dial")}); cmd == nil {
		t.Error("does not ask again an agent that is down")
	}
}

func TestActivityScreen_scrolls(t *testing.T) {
	_, s := activityScreen(t)
	for i := range 100 {
		s.events = append(s.events, agent.Event{Seq: uint64(100 - i), Op: agent.EventSign})
	}
	s.run, s.seq = "a", 100
	key := func(k rune) { s.Update(tea.KeyPressMsg{Code: k, Text: string(k)}) }
	key('G')
	if s.top != 100-s.visible() {
		t.Errorf("end: top %d", s.top)
	}
	key('g')
	key('j')
	if s.top != 1 {
		t.Errorf("down: top %d", s.top)
	}
	s.take(activityMsg{page: agent.EventPage{Run: "a", Last: 101, Events: []agent.Event{{Seq: 101}}}})
	if s.top != 2 {
		t.Errorf("a new event moved what is being read: top %d", s.top)
	}
	if n := len(strings.Split(s.View().Content, "\n")); n > s.height {
		t.Errorf("view is %d lines in %d", n, s.height)
	}
}
