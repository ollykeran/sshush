package tray

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"slices"
	"testing"
	"unsafe"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/vaultops"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// openKeys opens the main window on a vault with two keys, the first selected.
func openKeys(t *testing.T) (*testDialog, *testVault, func()) {
	t.Helper()
	v := newVault(t)
	for _, name := range []string{"alpha", "beta"} {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.agent.Add(sshagent.AddedKey{PrivateKey: key, Comment: name}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range v.store.AllIdentities() {
		tags, notes := []string{"a"}, "one\ntwo"
		if err := v.agent.EditKeyMeta(id.Fingerprint, agent.KeyMetaEdit{Tags: &tags, Notes: &notes}); err != nil {
			t.Fatal(err)
		}
	}
	d, done := openTabsOn(t, v.env())
	if n := len(activeMain.rows); n != 2 || activeMain.state.Meta == nil {
		t.Fatalf("%d keys, details %v", n, activeMain.state.Meta)
	}
	return d, v, done
}

// selectRow selects a row as a click does, and waits for what comes of it.
func selectRow(d *testDialog, row int) {
	d.u.t.Helper()
	item := lvItem{mask: 8, state: lvisSelected | lvisFocused, stateMask: lvisSelected | lvisFocused}
	onWindow(d, func() {
		procSendMessageW.Call(control(d.hwnd, idMainList), lvmSetItemState, uintptr(row), uintptr(unsafe.Pointer(&item)))
	})
	d.stays()
}

func idle(d *testDialog) {
	d.u.t.Helper()
	d.u.until("it is done", func() bool {
		d.send(d.hwnd, wmNull, 0, 0)
		return !activeMain.busy && !activeMain.probing
	})
}

func other(row int) int { return 1 - row }

// rowOf is the row of the key fp.
func rowOf(fp string) int {
	return slices.IndexFunc(activeMain.rows, func(id vaultops.IdentityView) bool { return id.Fingerprint == fp })
}

func TestNotesAreLines(t *testing.T) {
	d, v, done := openKeys(t)
	fp := activeMain.draft.fp
	if got := d.text(idKeyNotes); got != "one\r\ntwo" {
		t.Errorf("shows %q", got)
	}
	if activeMain.draft.dirty() || d.enabled(idKeySave) {
		t.Error("it has changed")
	}
	d.typeText(idKeyTags, " ")
	d.typeText(idKeyTags, "x")
	d.click(idKeySave)
	idle(d)
	meta, err := v.agent.AllKeyMeta()
	if err != nil || meta[fp].Notes != "one\ntwo" || !slices.Contains(meta[fp].Tags, "x") && !slices.Contains(meta[fp].Tags, "xa") {
		t.Errorf("saved tags: %+v, %v", meta[fp], err)
	}
	d.erase(idKeyNotes)
	d.typeText(idKeyNotes, "one\r\rthree") // Enter
	d.click(idKeySave)
	idle(d)
	if meta, err = v.agent.AllKeyMeta(); err != nil || meta[fp].Notes != "one\n\nthree" {
		t.Errorf("saved notes: %q, %v", meta[fp].Notes, err)
	}
	done()
}

// Choosing another key asks, once, what becomes of changes to this one.
func TestChoosingAnotherKeyAsks(t *testing.T) {
	asked, answer := 0, idCancel
	stub(t, &osMessageBox, func(uintptr, string, uint32) int { asked++; return answer })
	d, _, done := openKeys(t)
	first := activeMain.draft.fp
	to := other(rowOf(first))
	d.typeText(idKeyTags, "x")
	if !activeMain.draft.dirty() || !d.enabled(idKeySave) {
		t.Fatal("nothing has changed")
	}
	selectRow(d, to)
	if asked != 1 || activeMain.draft.fp != first || activeMain.selectedFp() != first || d.text(idKeyTags) == "a" {
		t.Errorf("cancelled: asked %d times; %+v", asked, activeMain.draft)
	}
	d.click(idMainTabVault)
	if got := checkedTab(d); got != idMainTabKeys || asked != 2 {
		t.Errorf("another page: asked %d times, on %d", asked, got)
	}
	answer = idNo
	selectRow(d, to)
	if asked != 3 || activeMain.selectedFp() == first || activeMain.draft.dirty() || d.text(idKeyTags) != "a" {
		t.Errorf("discarded: asked %d times; %+v", asked, activeMain.draft)
	}
	done()
}

// Saving goes on to the key chosen only once it is saved.
func TestChoosingAnotherKeySaves(t *testing.T) {
	stub(t, &osMessageBox, func(uintptr, string, uint32) int { return idYes })
	d, _, done := openKeys(t)
	first := activeMain.draft.fp
	to := other(rowOf(first))
	fail := true
	var saved agent.KeyMetaEdit
	stub(t, &saveMeta, func(_, _ string, e agent.KeyMetaEdit) error {
		if saved = e; fail {
			return errors.New("no")
		}
		return nil
	})
	d.typeText(idKeyTags, "x")
	selectRow(d, to)
	idle(d)
	if activeMain.selectedFp() != first || !activeMain.draft.dirty() || saved.Tags == nil || saved.Notes != nil {
		t.Errorf("not saved, it goes on: %+v", activeMain.draft)
	}
	fail = false
	selectRow(d, to)
	idle(d)
	d.stays()
	if activeMain.selectedFp() == first || activeMain.draft.dirty() {
		t.Errorf("saved, it stays: %+v", activeMain.draft)
	}
	done()
}

// Esc and the close button ask too, and keep the window open on Cancel.
func TestClosingAsks(t *testing.T) {
	asked, answer := 0, idCancel
	stub(t, &osMessageBox, func(uintptr, string, uint32) int { asked++; return answer })
	d, _, done := openKeys(t)
	d.typeText(idKeyNotes, "x")
	d.escape()
	d.stays()
	if asked != 1 {
		t.Errorf("asked %d times", asked)
	}
	answer = idNo
	done()
}

// A refresh keeps what is being typed, and the caret's place, and takes what
// is new for a key that is not being changed.
func TestRefreshKeepsTheDraft(t *testing.T) {
	stub(t, &osMessageBox, func(uintptr, string, uint32) int { return idNo })
	d, v, done := openKeys(t)
	tags := []string{"new"}
	if err := v.agent.EditKeyMeta(activeMain.draft.fp, agent.KeyMetaEdit{Tags: &tags}); err != nil {
		t.Fatal(err)
	}
	refresh(d)
	if got := d.text(idKeyTags); got != "new" {
		t.Errorf("not changed, it says %q", got)
	}
	d.send(d.hwnd, wmNextDlgCtl, d.item(idKeyTags), 1)
	d.typeText(idKeyTags, "x")
	d.send(d.item(idKeyTags), emSetSel, 1, 1)
	want, sel := d.text(idKeyTags), d.send(d.item(idKeyTags), emGetSel, 0, 0)
	refresh(d)
	if got := d.text(idKeyTags); got != want || d.focus() != idKeyTags || d.send(d.item(idKeyTags), emGetSel, 0, 0) != sel {
		t.Errorf("says %q, want %q; focus on %d", got, want, d.focus())
	}
	done()
}

// A key that goes while it is being changed leaves the changes, greyed.
func TestDraftOutlivesItsKey(t *testing.T) {
	answer := idCancel
	stub(t, &osMessageBox, func(uintptr, string, uint32) int { return answer })
	d, _, done := openKeys(t)
	d.typeText(idKeyTags, "x")
	want, fp := d.text(idKeyTags), activeMain.draft.fp
	state := activeMain.state
	onWindow(d, func() {
		w := activeMain
		w.state.Listed.Identities = slices.DeleteFunc(slices.Clone(state.Listed.Identities), func(id vaultops.IdentityView) bool { return id.Fingerprint == fp })
		w.fill(w.keepKey())
		w.updateButtons()
	})
	if d.text(idKeyTags) != want || d.enabled(idKeyTags) || d.enabled(idKeySave) || activeMain.selected() != nil {
		t.Errorf("says %q, enabled %v", d.text(idKeyTags), d.enabled(idKeyTags))
	}
	onWindow(d, func() {
		activeMain.state = state
		activeMain.fill(activeMain.keepKey())
		activeMain.updateButtons()
	})
	if activeMain.selectedFp() != fp || d.text(idKeyTags) != want || !d.enabled(idKeySave) {
		t.Errorf("back: %+v", activeMain.draft)
	}
	answer = idNo
	done()
}

// A vault locked meanwhile leaves them too, and unlocked takes them.
func TestDraftOutlivesALock(t *testing.T) {
	answer := idCancel
	stub(t, &osMessageBox, func(uintptr, string, uint32) int { return answer })
	d, v, done := openKeys(t)
	d.typeText(idKeyTags, "x")
	want := d.text(idKeyTags)
	v.lock(t)
	refresh(d)
	if d.text(idKeyTags) != want || d.enabled(idKeyTags) || d.enabled(idKeySave) {
		t.Errorf("locked, it says %q, enabled %v", d.text(idKeyTags), d.enabled(idKeyTags))
	}
	if err := v.agent.Unlock([]byte(v.pass)); err != nil {
		t.Fatal(err)
	}
	refresh(d)
	if d.text(idKeyTags) != want || !d.enabled(idKeySave) {
		t.Errorf("unlocked, it says %q", d.text(idKeyTags))
	}
	answer = idNo
	done()
}

// The check box sets what it shows, whatever the agent has meanwhile, and
// leaves the rest of the policy. Off asks first, with No the default.
func TestAskBox(t *testing.T) {
	asked, answer := 0, idNo
	stub(t, &osMessageBox, func(_ uintptr, _ string, flags uint32) int {
		if asked++; flags&mbDefButton2 == 0 {
			t.Error("No is not the default")
		}
		return answer
	})
	d, v, done := openKeys(t)
	fp := activeMain.selectedFp()
	if err := v.agent.SetKeyPolicy(fp, agent.KeyPolicy{Confirm: true, Forward: agent.ForwardDeny}); err != nil { // the window has not seen it
		t.Fatal(err)
	}
	d.send(d.hwnd, wmNextDlgCtl, d.item(idKeyAsk), 1)
	d.click(idKeyAsk)
	idle(d)
	if p := v.agent.KeyPolicy(fp); !p.Confirm || p.Forward != agent.ForwardDeny || asked != 0 {
		t.Errorf("on: %+v, asked %d times", p, asked)
	}
	if d.focus() != idKeyAsk || d.send(d.item(idKeyAsk), bmGetCheckMsg, 0, 0) != 1 {
		t.Errorf("focus on %d", d.focus())
	}
	d.click(idKeyAsk)
	idle(d)
	if p := v.agent.KeyPolicy(fp); !p.Confirm || asked != 1 || d.send(d.item(idKeyAsk), bmGetCheckMsg, 0, 0) != 1 {
		t.Errorf("refused: %+v, asked %d times", p, asked)
	}
	answer = idYes
	d.click(idKeyAsk)
	idle(d)
	if p := v.agent.KeyPolicy(fp); p.Confirm || p.Forward != agent.ForwardDeny {
		t.Errorf("off: %+v", p)
	}
	done()
}

// The error comes when the field is left, or with Save, which goes to it.
func TestDraftError(t *testing.T) {
	stub(t, &osMessageBox, func(uintptr, string, uint32) int { return idNo })
	d, _, done := openKeys(t)
	const problem = `"soon" is not a date such as 2027-01-31.`
	says := func(when, want string) {
		t.Helper()
		if got := d.text(idKeyError); got != want {
			t.Errorf("%s it says %q, want %q", when, got, want)
		}
	}
	to := func(id int) { d.send(d.hwnd, wmNextDlgCtl, d.item(id), 1) }
	says("at first", expiresHint)
	to(idKeyExpires)
	d.typeText(idKeyExpires, "soon")
	says("typing", "Not saved yet.")
	to(idKeyNotes)
	says("left", problem)
	if !d.enabled(idKeySave) {
		t.Error("Save cannot say what is wrong")
	}
	d.erase(idKeyExpires)
	says("put right", expiresHint)
	d.typeText(idKeyExpires, "soon")
	says("wrong again", "Not saved yet.")
	d.click(idKeySave)
	says("saving", problem)
	if d.focus() != idKeyExpires || activeMain.busy || !activeMain.statusErr {
		t.Errorf("Save: focus on %d, busy %v", d.focus(), activeMain.busy)
	}
	d.click(idKeyTabData)
	onWindow(d, func() { activeMain.saveDetails(nil) })
	if activeMain.keyView != viewDetails || d.focus() != idKeyExpires {
		t.Errorf("view %d, focus on %d", activeMain.keyView, d.focus())
	}
	done()
}
