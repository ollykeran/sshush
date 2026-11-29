package tui

import (
	"context"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/ollykeran/sshush/internal/doctor"
	"github.com/ollykeran/sshush/internal/theme"
)

func press(s *DoctorScreen, code rune) tea.Cmd {
	_, cmd := s.Update(tea.KeyPressMsg{Code: code})
	return cmd
}

func TestDoctorScreen(t *testing.T) {
	sk := NewTUI("none.toml", "none.sock", theme.DefaultTheme(), "keys", "")
	sk.width, sk.height = 120, 30
	i := sk.findPageIndex("doctor")
	if i < 0 {
		t.Fatal("no Doctor tab")
	}
	s := sk.pages[i].model.(*DoctorScreen)
	if cmd := s.Refresh(); cmd == nil {
		t.Fatal("shown for the first time, it checks nothing")
	}
	applied := false
	s.Update(doctorReportMsg{report: doctor.Report{
		{ID: "a", Title: "Broken", Result: doctor.Result{Status: doctor.Fail, Detail: "is broken",
			Fix: &doctor.Fix{Describe: "Mend it", Apply: func(context.Context) error { applied = true; return nil }}}},
		{ID: "b", Title: "Fine", Result: doctor.Result{Status: doctor.OK, Detail: "is fine"}},
	}})
	if view := s.View().Content; !strings.Contains(view, "Broken") || !strings.Contains(view, "Mend it") {
		t.Errorf("view:\n%s", view)
	}
	if s.Refresh() != nil {
		t.Error("checks again each time the tab is shown")
	}

	// Anything but y is a no.
	press(s, tea.KeyEnter)
	if !s.HasModal() {
		t.Fatal("enter does not ask")
	}
	if cmd := press(s, 'n'); cmd != nil || s.HasModal() || applied {
		t.Error("n applied the fix")
	}
	press(s, tea.KeyEnter)
	cmd := press(s, 'y')
	if cmd == nil {
		t.Fatal("y does nothing")
	}
	if applied {
		t.Error("applied on the program's own loop")
	}
	msg := cmd()
	if !applied {
		t.Error("not applied")
	}
	if _, cmd := s.Update(msg); cmd == nil {
		t.Error("does not check again after a fix")
	}

	s.Update(doctorReportMsg{report: s.report})
	s.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	press(s, tea.KeyEnter)
	if s.HasModal() {
		t.Error("asks to fix what has no fix")
	}
	// A shorter report keeps the selection in it.
	s.Update(doctorReportMsg{report: s.report[:1]})
	_ = s.View()
	s.Update(doctorReportMsg{})
	_ = s.View()
	press(s, tea.KeyEnter)
}
