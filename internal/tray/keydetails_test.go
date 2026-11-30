package tray

import (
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
