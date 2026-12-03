package tray

import (
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/vaultops"
)

func TestAskLabel(t *testing.T) {
	for _, tc := range []struct {
		policies map[string]agent.KeyPolicy
		want     string
	}{
		{nil, "–"},
		{map[string]agent.KeyPolicy{}, "Default"},
		{map[string]agent.KeyPolicy{"k": {Confirm: true}}, "Always"},
		{map[string]agent.KeyPolicy{"k": {Forward: agent.ForwardAllow}}, "Default"},
		{map[string]agent.KeyPolicy{"k": {Forward: agent.ForwardDeny}}, "Default · limits"},
		{map[string]agent.KeyPolicy{"k": {Confirm: true, Hosts: []string{"h"}}}, "Always · limits"},
	} {
		if got := askLabel(tc.policies, "k"); got != tc.want {
			t.Errorf("%v: got %q, want %q", tc.policies, got, tc.want)
		}
	}
	if got := askCaption(map[string]agent.KeyPolicy{"k": {Forward: agent.ForwardAsk, Hosts: []string{"h", "i"}}}, "k"); got != "Asks over forwarded connections; forwarded only to 2 hosts." {
		t.Errorf("says %q", got)
	}
	if got := askCaption(nil, "k"); got != "Not known: the agent is off, locked, or does not say." {
		t.Errorf("says %q", got)
	}
}

func draftOf(m agent.KeyMeta) detailDraft {
	return newDraft(vaultops.IdentityView{Fingerprint: "k", Comment: "work"}, m)
}

// Notes keep their lines, and what is not changed is not saved.
func TestDraftKeepsLines(t *testing.T) {
	d := draftOf(agent.KeyMeta{Tags: []string{"a", "b"}, Notes: "one\n\n  two"})
	if d.now.notes = fieldNotes(fieldText(d.now.notes)); d.dirty() {
		t.Error("showing the notes changes them")
	}
	d.now.tags = "a, b c"
	if e := d.edit(); e.Notes != nil || e.ExpiresOn != nil || len(*e.Tags) != 3 {
		t.Errorf("tags alone: %+v", e)
	}
	d.now.notes = fieldNotes("one\r\n\r\n  two\r\nthree")
	if e := d.edit(); *e.Notes != "one\n\n  two\nthree" || e.Check() != nil {
		t.Errorf("notes: %q, %v", *e.Notes, e.Check())
	}
	d = draftOf(agent.KeyMeta{Tags: []string{"a"}})
	if d.now.tags = "a "; d.dirty() {
		t.Error("a space is a change")
	}
}

func TestDraftProblem(t *testing.T) {
	d := draftOf(agent.KeyMeta{})
	d.now.expires = "soon"
	if id, text := d.problem(); id != idKeyExpires || text != `"soon" is not a date such as 2027-01-31.` {
		t.Errorf("%d: %q", id, text)
	}
	d.now.expires = " 2027-01-31 "
	if id, text := d.problem(); id != 0 || *d.edit().ExpiresOn != "2027-01-31" {
		t.Errorf("%d: %q", id, text)
	}
}

// The line under the fields is under one of them: the others' have their name.
func TestDetailsLine(t *testing.T) {
	m := agent.KeyMeta{}
	for name, tc := range map[string]struct {
		change func(*detailDraft)
		shown  uint16
		known  bool
		want   string
		kind   lineKind
	}{
		"nothing":   {func(*detailDraft) {}, 0, true, expiresHint, lineHint},
		"not known": {func(*detailDraft) {}, 0, false, "Not known now: these come from the agent.", lineText},
		"changed":   {func(d *detailDraft) { d.now.notes = "n" }, 0, true, "Not saved yet.", lineText},
		"typing":    {func(d *detailDraft) { d.now.expires = "2" }, 0, true, "Not saved yet.", lineText},
		"left":      {func(d *detailDraft) { d.now.expires = "2" }, idKeyExpires, true, `"2" is not a date such as 2027-01-31.`, lineError},
		"another":   {func(d *detailDraft) { d.now.expires = "2" }, idKeyTags, true, "Not saved yet.", lineText},
	} {
		d := draftOf(m)
		tc.change(&d)
		if text, kind := detailsLine(d, tc.shown, tc.known); text != tc.want || kind != tc.kind {
			t.Errorf("%s: %q, %d", name, text, kind)
		}
	}
	for field, change := range map[string]func(*detailDraft){
		"Tags: ":  func(d *detailDraft) { d.now.tags = strings.Repeat("x", 10000) },
		"Notes: ": func(d *detailDraft) { d.now.notes = strings.Repeat("x", 100000) },
	} {
		d := draftOf(m)
		change(&d)
		if _, text := d.problem(); !strings.HasPrefix(text, field) {
			t.Errorf("%s%q", field, text)
		}
	}
}

func TestNotifyLabel(t *testing.T) {
	for _, tc := range []struct {
		p    NotifyPolicy
		want string
	}{
		{NotifyPolicy{}, "Noti&fy when used (off in Settings)"},
		{NotifyPolicy{MarkedOnly: true}, "Noti&fy when used (off in Settings)"},
		{NotifyPolicy{On: true}, "Noti&fy when used (on for every key)"},
		{NotifyPolicy{On: true, MarkedOnly: true}, "Noti&fy when used"},
	} {
		if got := notifyLabel(tc.p); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.p, got, tc.want)
		}
	}
}

// A refresh takes what the user has not changed, and leaves what they have.
func TestDraftRefresh(t *testing.T) {
	m := agent.KeyMeta{Tags: []string{"a"}, Notes: "n"}
	d := draftOf(m)
	d.now.notes = "mine"
	m.Tags = []string{"a", "b"}
	if d.refresh(m) || d.now.tags != "a b" || d.now.notes != "mine" || !d.dirty() {
		t.Errorf("other field: %+v", d)
	}
	m.Notes = "theirs"
	if !d.refresh(m) || d.now.notes != "mine" {
		t.Errorf("same field: %+v", d)
	}
	if d.refresh(m) {
		t.Error("says so twice")
	}
	m.Notes = "mine"
	if d.refresh(m) || d.dirty() {
		t.Errorf("saved: %+v", d)
	}
	d.now.tags = "a b "
	if d.refresh(m); d.now.tags != "a b " {
		t.Errorf("takes the space being typed: %q", d.now.tags)
	}
}
