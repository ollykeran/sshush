package tray

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/vaultops"
)

// The Keys page's details pane has two views of the selected key: Details,
// where what is kept of it is changed, and Key data, what it is. The check
// boxes act at once; the fields wait for Save, so nothing half typed is kept.
// What they show and save is worked out here, so it is tested on every OS.

// The details pane's item IDs, apart from the main window's.
const (
	idKeyCopy = 1400 + iota
	idKeyTabDetails
	idKeyTabData
	idKeyAsk
	idKeyAskCaption
	idKeyNotify
	idKeyAutoload
	idKeyTagsLabel
	idKeyTags
	idKeyExpiresLabel
	idKeyExpires
	idKeyError
	idKeyNotesLabel
	idKeyNotes
	idKeySave
)

// The details pane's views.
const (
	viewDetails = iota
	viewData
)

// Controls the details pane has in both views, and in each.
var (
	paneControls    = []uint16{idKeyTabDetails, idKeyTabData, idKeyCopy, idMainLoad, idMainRename, idKeyMore, idMainRemove}
	detailsControls = []uint16{idKeyAsk, idKeyAskCaption, idKeyNotify, idKeyAutoload, idKeyTagsLabel, idKeyTags,
		idKeyExpiresLabel, idKeyExpires, idKeyError, idKeyNotesLabel, idKeyNotes, idKeySave}
	dataControls = []uint16{idMainFpLabel, idMainFp, idMainCopyFp, idMainPubLabel, idMainPub, idMainCopyPub,
		idMainCertLabel, idMainCert, idMainAttachCert, idMainFromLabel, idMainFrom, idMainOpenFrom}
	// draftFields are what Save saves.
	draftFields = []uint16{idKeyTags, idKeyExpires, idKeyNotes}
)

// askLabel is the list's word for whether a key is asked about: what the key
// itself says. What else is asked is for the agent's mode, which it does not
// tell, and which for a security key is not used at all.
func askLabel(policies map[string]agent.KeyPolicy, fp string) string {
	if policies == nil || fp == "" {
		return "–"
	}
	p := policies[fp]
	label := "Default"
	if p.Confirm {
		label = "Always"
	}
	if p.Forward == agent.ForwardDeny || p.Forward == agent.ForwardAsk || len(p.Hosts) > 0 {
		label += " · limits"
	}
	return label
}

// askCaption says what else a key's policy says, under the check box.
func askCaption(policies map[string]agent.KeyPolicy, fp string) string {
	if policies == nil || fp == "" {
		return "Not known: the agent is off, locked, or does not say."
	}
	p := policies[fp]
	var parts []string
	switch p.Forward {
	case agent.ForwardDeny:
		parts = append(parts, "Refused over forwarded connections")
	case agent.ForwardAsk:
		parts = append(parts, "Asks over forwarded connections")
	}
	if n := len(p.Hosts); n > 0 && p.Forward != agent.ForwardDeny {
		parts = append(parts, "forwarded only to "+plural(n, "host"))
	}
	if len(parts) > 0 {
		return upperFirstRune(strings.Join(parts, "; ")) + "."
	}
	if p.Confirm {
		return "Whatever the Approval setting says."
	}
	return "Off: the Approval setting decides."
}

// detailText is what the fields say of a key. Notes' lines end with \n.
type detailText struct{ tags, expires, notes string }

func detailTextOf(m agent.KeyMeta) detailText {
	return detailText{strings.Join(m.Tags, " "), m.ExpiresOn, m.Notes}
}

// fieldText and fieldNotes convert notes to and from what a Windows edit
// control has: its lines end with \r\n, and the agent takes no \r.
func fieldText(notes string) string { return strings.ReplaceAll(notes, "\n", "\r\n") }
func fieldNotes(text string) string { return strings.ReplaceAll(text, "\r\n", "\n") }

// detailDraft is the fields' text for the key fp: as kept, and as it is now.
type detailDraft struct {
	fp, name    string
	stored, now detailText
}

func newDraft(id vaultops.IdentityView, m agent.KeyMeta) detailDraft {
	t := detailTextOf(m)
	return detailDraft{fp: id.Fingerprint, name: identityName(id), stored: t, now: t}
}

// edit is what Save changes: only the fields that say something new.
func (d detailDraft) edit() agent.KeyMetaEdit {
	var e agent.KeyMetaEdit
	if tags := parseTags(d.now.tags); !slices.Equal(tags, parseTags(d.stored.tags)) {
		e.Tags = &tags
	}
	if expires := strings.TrimSpace(d.now.expires); expires != d.stored.expires {
		e.ExpiresOn = &expires
	}
	if d.now.notes != d.stored.notes {
		e.Notes = &d.now.notes
	}
	return e
}

func (d detailDraft) dirty() bool {
	e := d.edit()
	return d.fp != "" && (e.Tags != nil || e.ExpiresOn != nil || e.Notes != nil)
}

// problem is the first thing wrong with the draft, and the field it is in.
func (d detailDraft) problem() (field uint16, text string) {
	e := d.edit()
	for _, f := range []struct {
		id   uint16
		name string // for those the line is not under
		e    agent.KeyMetaEdit
	}{{idKeyTags, "Tags: ", agent.KeyMetaEdit{Tags: e.Tags}}, {idKeyExpires, "", agent.KeyMetaEdit{ExpiresOn: e.ExpiresOn}}, {idKeyNotes, "Notes: ", agent.KeyMetaEdit{Notes: e.Notes}}} {
		if err := f.e.Check(); err != nil {
			return f.id, f.name + upperFirstRune(err.Error()) + "."
		}
	}
	return 0, ""
}

// detailsLine is what the line under the fields says, as what. shown is the
// field whose problem is shown: one being typed in is not wrong yet. known
// says that the agent tells what is kept of the key.
func detailsLine(d detailDraft, shown uint16, known bool) (text string, kind lineKind) {
	field, problem := d.problem()
	switch {
	case problem != "" && field == shown:
		return problem, lineError
	case d.dirty():
		return "Not saved yet.", lineText
	case !known:
		return "Not known now: these come from the agent.", lineText
	}
	return expiresHint, lineHint
}

// expiresHint says what the date is for, and how it is written.
const expiresHint = "Audit warns from this date, such as 2027-01-31."

type lineKind int

const (
	lineText lineKind = iota
	lineHint
	lineError
)

// notifyLabel is the Notify box's text: the mark means nothing while the
// settings say otherwise.
func notifyLabel(p NotifyPolicy) string {
	const label = "Noti&fy when used"
	switch {
	case !p.On:
		return label + " (off in Settings)"
	case !p.MarkedOnly:
		return label + " (on for every key)"
	}
	return label
}

// refresh takes what is kept of the key now. A field the user has changed
// stays as they have it; clash says that one was changed elsewhere too.
func (d *detailDraft) refresh(m agent.KeyMeta) (clash bool) {
	e, t := d.edit(), detailTextOf(m)
	take := func(changed bool, stored, now *string, fresh string) {
		if !changed {
			*now = fresh
		} else if *stored != fresh && *now != fresh {
			clash = true
		}
		*stored = fresh
	}
	// A field that says the same in other words, as a space after a tag being
	// typed, is left alone too.
	take(e.Tags != nil || d.now.tags != d.stored.tags && t.tags == d.stored.tags, &d.stored.tags, &d.now.tags, t.tags)
	take(e.ExpiresOn != nil || d.now.expires != d.stored.expires && t.expires == d.stored.expires, &d.stored.expires, &d.now.expires, t.expires)
	take(e.Notes != nil, &d.stored.notes, &d.now.notes, t.notes)
	return clash
}

// dataMeta is m without what the Details view shows.
func dataMeta(m agent.KeyMeta) agent.KeyMeta {
	m.Tags, m.Notes, m.Notify, m.ExpiresOn = nil, "", false, ""
	return m
}

// leaveQuestion asks what becomes of a draft. canSave says that it could be saved.
func leaveQuestion(name string, canSave bool) string {
	if !canSave {
		return fmt.Sprintf("The changes to %s cannot be saved now. Discard them?", name)
	}
	return fmt.Sprintf("Save the changes to %s?", name)
}
