package tray

import (
	"slices"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/vaultops"
	"golang.org/x/sys/windows"
)

// maxNotesChars is the most the notes' field takes; the agent checks the bytes.
const maxNotesChars = 4096

func (w *mainWindow) initDetails() {
	procSendMessageW.Call(control(w.hwnd, idKeyNotes), emSetLimitText, maxNotesChars, 0)
	w.checkKeyTab()
}

func (w *mainWindow) checkKeyTab() {
	for _, id := range []int{idKeyTabDetails, idKeyTabData} {
		procSendMessageW.Call(control(w.hwnd, id), bmSetCheck, boolArg(w.chosen(uint16(id))), 0)
		procRedrawWindow.Call(control(w.hwnd, id), 0, 0, rdwInvalidate|rdwErase)
	}
}

// keepKey is the key to select again when the list is filled: one with
// changes not saved, whatever is selected, which may be nothing.
func (w *mainWindow) keepKey() string {
	if w.draft.dirty() {
		return w.draft.fp
	}
	return w.selectedFp()
}

// withDraftKey keeps the key with changes not saved in the list when the
// filter would leave it out.
func (w *mainWindow) withDraftKey(rows []vaultops.IdentityView) []vaultops.IdentityView {
	is := func(id vaultops.IdentityView) bool { return id.Fingerprint == w.draft.fp }
	if !w.draft.dirty() || slices.ContainsFunc(rows, is) {
		return rows
	}
	all := w.state.Rows()
	if i := slices.IndexFunc(all, is); i >= 0 {
		rows = append(slices.Clone(rows), all[i])
	}
	return rows
}

// updateDetails shows the selected key, or the one with changes not saved
// that the list no longer has, in the details pane.
func (w *mainWindow) updateDetails(onKeys func(uint16, bool)) {
	sel := w.selected()
	gone := w.draft.dirty() && (sel == nil || sel.Fingerprint != w.draft.fp)
	var meta agent.KeyMeta
	if sel != nil {
		meta = metaOf(w.state, sel)
	}
	work := keyWork(w.state, sel)
	switch {
	case gone:
		w.detail.Empty = false
		setText(control(w.hwnd, idMainDetailTitle), w.draft.name)
		setText(control(w.hwnd, idMainDetailSub), "Not listed now. Your changes are kept here until it is.")
	case sel == nil:
		w.draft = detailDraft{}
	case sel.Fingerprint != w.draft.fp:
		w.draft = newDraft(*sel, meta)
	case work.Details: // otherwise it says nothing of what is kept
		if w.draft.refresh(meta) {
			w.setStatus("The details of "+w.draft.name+" were changed elsewhere too. Saving replaces that with yours.", true)
		}
	case !w.draft.dirty():
		w.draft = newDraft(*sel, meta)
	}
	for _, id := range paneControls {
		onKeys(id, !w.detail.Empty)
	}
	view := w.keyView
	if gone {
		view = viewDetails // there is no data
	}
	for _, id := range detailsControls {
		onKeys(id, !w.detail.Empty && view == viewDetails)
	}
	for _, id := range dataControls {
		onKeys(id, !w.detail.Empty && view == viewData)
	}
	if !w.state.showsVault() {
		// Autoload and Remove mean nothing to an agent that is not a vault.
		onKeys(idKeyAutoload, false)
		onKeys(idMainRemove, false)
	}

	enable := func(id int, on bool) { procEnableWindow.Call(control(w.hwnd, id), boolArg(on)) }
	check := func(id int, on bool) {
		procSendMessageW.Call(control(w.hwnd, id), bmSetCheck, boolArg(on), 0)
	}
	here := sel != nil && !gone && sel.Fingerprint != ""
	fp := ""
	if here {
		fp = sel.Fingerprint
	}
	check(idKeyAsk, w.state.Policies[fp].Confirm)
	enable(idKeyAsk, here && w.state.Policies != nil && !w.busy)
	setText(control(w.hwnd, idKeyAskCaption), askCaption(w.state.Policies, fp))
	setText(control(w.hwnd, idKeyNotify), notifyLabel(w.t.notifyPolicy()))
	check(idKeyNotify, here && w.t.notifyPolicy().Marked[fp])
	enable(idKeyNotify, here && !w.busy)
	check(idKeyAutoload, here && sel.Autoload)
	enable(idKeyAutoload, here && w.actions().Autoload)
	enable(idKeyTabData, !gone)
	for _, id := range draftFields {
		enable(int(id), here && work.Details && !w.busy)
	}
	w.fillingDraft = true
	setText(control(w.hwnd, idKeyTags), w.draft.now.tags)
	setText(control(w.hwnd, idKeyExpires), w.draft.now.expires)
	setText(control(w.hwnd, idKeyNotes), fieldText(w.draft.now.notes))
	w.fillingDraft = false
	w.updateDraft()
}

// updateDraft says how the fields stand, and enables Save.
func (w *mainWindow) updateDraft() {
	if field, _ := w.draft.problem(); field != w.draftShown {
		w.draftShown = 0 // put right
	}
	sel := w.selected()
	text, kind := detailsLine(w.draft, w.draftShown, sel == nil || keyWork(w.state, sel).Details)
	h := control(w.hwnd, idKeyError)
	if windowText(h) != text || w.draftLine != kind {
		w.draftLine = kind
		setText(h, text)
		procRedrawWindow.Call(h, 0, 0, rdwInvalidate|rdwErase) // its colour may change
		if kind != lineHint {
			announce(h)
		}
	}
	procEnableWindow.Call(control(w.hwnd, idKeySave), boolArg(w.canSaveDraft()))
}

// canSaveDraft reports whether Save has something to do. With a problem it
// says so, and goes to the field.
func (w *mainWindow) canSaveDraft() bool {
	return w.draft.dirty() && w.draftHere() && !w.busy
}

// draftHere reports that the key with changes is the selected one, and that
// the agent takes changes to it.
func (w *mainWindow) draftHere() bool {
	sel := w.selected()
	return sel != nil && sel.Fingerprint == w.draft.fp && keyWork(w.state, sel).Details
}

// keyCommand handles a notification from one of the details pane's own
// controls, reporting whether it was one.
func (w *mainWindow) keyCommand(id, code uint16) bool {
	if id <= idKeyCopy || id > idKeySave {
		return false
	}
	if slices.Contains(draftFields, id) {
		if code == enChange && !w.fillingDraft {
			text := windowText(control(w.hwnd, int(id)))
			switch id {
			case idKeyTags:
				w.draft.now.tags = text
			case idKeyExpires:
				w.draft.now.expires = text
			case idKeyNotes:
				w.draft.now.notes = fieldNotes(text)
			}
			w.updateDraft()
		}
		if field, _ := w.draft.problem(); code == enKillFocus && field == id && !w.leaving {
			w.draftShown = field
			w.updateDraft()
		}
		return true
	}
	if code != bnClicked {
		return true
	}
	checked, _, _ := procSendMessageW.Call(control(w.hwnd, int(id)), bmGetCheck, 0, 0)
	switch id {
	case idKeyAsk:
		w.setConfirm(checked == 1)
	case idKeyNotify:
		w.setNotify(checked == 1)
	case idKeyAutoload:
		w.setAutoload(checked == 1)
	case idKeySave:
		w.saveDetails(nil)
	case idKeyTabDetails, idKeyTabData:
		// An arrow key clicks a tab twice; the second changes nothing.
		if view := keyViewOf(id); view != w.keyView {
			w.keyView = view
			w.updateButtons()
		}
		w.checkKeyTab()
	}
	return true
}

// saveDetails saves the fields, and then does then, if it is not nil.
func (w *mainWindow) saveDetails(then func()) {
	if field, problem := w.draft.problem(); problem != "" {
		w.setStatus("Not saved: "+problem, true)
		w.draftShown = field
		w.updateDraft()
		if w.keyView != viewDetails {
			w.keyView = viewDetails
			w.checkKeyTab()
			w.updateButtons()
		}
		procSendMessageW.Call(w.hwnd, wmNextDlgCtl, control(w.hwnd, int(field)), 1)
		return
	}
	if !w.canSaveDraft() {
		return
	}
	saved, socketPath := w.draft, w.t.environment().SocketPath
	w.run("Saving…", func() opResult {
		res := done("Saved the details of "+saved.name+".", saveMeta(socketPath, saved.fp, saved.edit()))
		if res.err == nil {
			res.after = func() {
				w.dropDraft(saved.fp)
				if then != nil {
					then()
				}
			}
		}
		return res
	})
}

// dropDraft forgets the changes to the key fp, and shows it as it is kept.
func (w *mainWindow) dropDraft(fp string) {
	if w.draft.fp != fp {
		return
	}
	w.draft = detailDraft{}
	w.fill(w.selectedFp())
	w.updateButtons()
}

// leaveDetails asks what to do with changes to the key's details before they
// are left, and then does then, once they are saved or discarded.
func (w *mainWindow) leaveDetails(then func()) {
	if !w.draft.dirty() {
		then()
		return
	}
	if w.asking || w.busy {
		return
	}
	w.asking, w.leaving = true, true // the question moves the focus, which clicks a tab
	canSave := w.draftHere()
	flags := uint32(mbYesNoCancel)
	if !canSave {
		flags = mbYesNo | mbDefButton2
	}
	answer := messageBoxOwned(w.hwnd, leaveQuestion(w.draft.name, canSave), flags|windows.MB_ICONQUESTION)
	w.asking, w.leaving = false, false
	switch {
	case canSave && answer == idYes:
		w.saveDetails(then)
	case canSave && answer == idNo, !canSave && answer == idYes:
		w.dropDraft(w.draft.fp)
		then()
	}
}

// askKey asks, once the list is done, whether another key may be shown.
func (w *mainWindow) askKey() { procPostMessageW.Call(w.hwnd, wmMainKey, 0, 0) }

// keyChanged asks what becomes of the changes to the key before, which is
// selected again meanwhile, then selects the one chosen.
func (w *mainWindow) keyChanged() {
	to := w.selectedFp()
	if !w.draft.dirty() || to == w.draft.fp || w.asking {
		return
	}
	w.fill(w.draft.fp)
	w.updateButtons()
	if to == "" {
		return // only a click beside the keys
	}
	w.leaveDetails(func() {
		w.fill(to)
		w.updateButtons()
	})
}

// giveFocusBack gives the focus back to the control that was greyed while an
// operation ran, if it has gone nowhere else since.
func (w *mainWindow) giveFocusBack(background bool) {
	id := w.lostFocus
	if background || id == 0 || w.busy {
		return
	}
	w.lostFocus = 0
	h := control(w.hwnd, id)
	on, _, _ := procIsWindowEnabled.Call(h)
	focus, _, _ := procGetFocus.Call()
	at, _, _ := procGetDlgCtrlID.Call(focus)
	if on != 0 && !w.hidden[uint16(id)] && (int(at) == idMainList || int(at) == idWSLList || tabPage(uint16(at)) >= 0) {
		procSendMessageW.Call(w.hwnd, wmNextDlgCtl, h, 1)
	}
}
