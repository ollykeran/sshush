package tray

import (
	"errors"
	"strings"
	"unsafe"

	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/runtime"
	"golang.org/x/sys/windows"
)

// The Settings page's categories, and the settings there that act at once.

const (
	enKillFocus = 0x0200
)

// appState is the page's part for [tray].
type appState struct {
	loaded       bool
	saved        config.TrayConfig
	lock, unlock []string // what the hotkeys' drop-downs offer
	// failed are the hotkeys another program has, and caption and problem
	// what is wrong with what was last changed.
	failed  []string
	caption uint16
	problem string
}

func (w *mainWindow) initSettings() {
	list := control(w.hwnd, idCatList)
	style := uintptr(lvsExFullRowSelect | lvsExDoubleBuffer)
	procSendMessageW.Call(list, lvmSetExtendedStyle, style, style)
	col := lvColumn{mask: lvcfWidth, cx: 80}
	procSendMessageW.Call(list, lvmInsertColumnW, 0, uintptr(unsafe.Pointer(&col)))
	for i, c := range categories {
		text, _ := windows.UTF16PtrFromString(c.name)
		item := lvItem{mask: lvifText, item: int32(i), text: text}
		procSendMessageW.Call(list, lvmInsertItemW, 0, uintptr(unsafe.Pointer(&item)))
	}
	w.selectCategory(catGeneral)
	for _, m := range approvalModes {
		text, _ := windows.UTF16PtrFromString(m.label)
		procSendMessageW.Call(control(w.hwnd, idAskMode), cbAddString, 0, uintptr(unsafe.Pointer(text)))
	}
	w.showApproval()
	w.loadApp()
}

// selectCategory chooses category i, as the user does in the list.
func (w *mainWindow) selectCategory(i int) {
	item := lvItem{state: lvisSelected | lvisFocused, stateMask: lvisSelected | lvisFocused}
	procSendMessageW.Call(control(w.hwnd, idCatList), lvmSetItemState, uintptr(i), uintptr(unsafe.Pointer(&item)))
	w.category = i
}

// categoryChanged shows the category chosen in the list. A click beside them
// chooses none, and the one shown stays.
func (w *mainWindow) categoryChanged() {
	r, _, _ := procSendMessageW.Call(control(w.hwnd, idCatList), lvmGetNextItem, ^uintptr(0), lvniSelected)
	if i := int(int32(r)); i >= 0 && i < len(categories) && i != w.category {
		w.category = i
		w.updateButtons()
		w.categoryShown()
	}
}

// categoryShown does what a category does when it comes up.
func (w *mainWindow) categoryShown() {
	if w.page == pageSettings && w.category == catWSL {
		w.askWSL()
	}
}

// openSetting shows the category of the control id and puts the focus there.
func (w *mainWindow) openSetting(id uint16) {
	cat, focus := categoryOf(id)
	w.selectCategory(cat)
	w.updateButtons()
	w.categoryShown()
	procSendMessageW.Call(w.hwnd, wmNextDlgCtl, control(w.hwnd, int(focus)), 1)
}

// loadApp reads [tray] into the page.
func (w *mainWindow) loadApp() {
	a := &w.app
	c, err := config.ReadTray(runtime.ConfigPathDefault())
	a.loaded, a.caption, a.problem = err == nil, 0, ""
	if err != nil {
		w.setStatus(oneLine(err.Error()), true)
		return
	}
	a.saved = c
	w.fillApp()
}

func (w *mainWindow) fillApp() {
	a := &w.app
	f := appFormOf(a.saved)
	a.lock, a.unlock = hotkeyChoices(lockHotkeys, f.lock), hotkeyChoices(unlockHotkeys, f.unlock)
	hotkeys := func(id int, choices []string, current string) {
		var labels []string
		sel := 0
		for i, h := range choices {
			labels = append(labels, hotkeyLabel(h))
			if h == current {
				sel = i
			}
		}
		fillCombo(control(w.hwnd, id), labels, sel)
	}
	hotkeys(idAppLock, a.lock, f.lock)
	hotkeys(idAppUnlock, a.unlock, f.unlock)
	var labels []string
	for _, t := range terminalChoices {
		labels = append(labels, t.label)
	}
	fillCombo(control(w.hwnd, idAppTerminal), labels, f.terminal)
	if f.command == "" {
		f.command = "alacritty -e ssh %h"
	}
	setText(control(w.hwnd, idAppCommand), f.command)
	w.setCheck(idAppPuTTY, f.putty)
	w.setCheck(idAppMoba, f.moba)
	w.setCheck(idAppWSL, f.wsl)
	labels = nil
	for _, c := range mobaChoices {
		labels = append(labels, c.label)
	}
	fillCombo(control(w.hwnd, idAppMobaOpen), labels, f.mobaOpen)
	w.setCheck(idAppUpdates, f.updates)
	w.setCheck(idAppFlash, f.flash)
}

func (w *mainWindow) setCheck(id uint16, on bool) {
	procSendMessageW.Call(control(w.hwnd, int(id)), bmSetCheck, boolArg(on), 0)
}

// appForm is what the page says of [tray] now.
func (w *mainWindow) appForm() appForm {
	chosen := func(id int, choices []string) string {
		if i := comboIndex(w.hwnd, id); i >= 0 && i < len(choices) {
			return choices[i]
		}
		return ""
	}
	return appForm{
		lock: chosen(idAppLock, w.app.lock), unlock: chosen(idAppUnlock, w.app.unlock),
		terminal: comboIndex(w.hwnd, idAppTerminal), command: windowText(control(w.hwnd, idAppCommand)),
		putty: w.checked(idAppPuTTY), updates: w.checked(idAppUpdates), flash: w.checked(idAppFlash),
		moba: w.checked(idAppMoba), wsl: w.checked(idAppWSL), mobaOpen: comboIndex(w.hwnd, idAppMobaOpen),
	}
}

func comboIndex(hwnd uintptr, id int) int {
	r, _, _ := procSendMessageW.Call(control(hwnd, id), cbGetCurSel, 0, 0)
	return int(int32(r))
}

// appChanged saves what the control id is about, and reports whether it could.
func (w *mainWindow) appChanged(id uint16) bool {
	a := &w.app
	if !a.loaded {
		return true
	}
	path := runtime.ConfigPathDefault()
	old, err := config.ReadTray(path) // it may have been changed elsewhere
	var c config.TrayConfig
	a.caption, a.problem = 0, ""
	if err == nil {
		c, a.caption, a.problem = appChange(old, w.appForm(), id)
	}
	if err == nil && a.problem == "" && c != old {
		err = config.WriteTrayToPath(path, c)
	}
	switch {
	case err != nil:
		w.setStatus("Not saved: "+oneLine(err.Error()), true)
		w.fillApp()
	case a.problem != "":
		w.setStatus("Not saved: "+a.problem, true)
	case c != old:
		a.saved = c
		failed := w.t.readTrayConfig()
		if c.HotkeyLock != old.HotkeyLock || c.HotkeyUnlock != old.HotkeyUnlock {
			a.failed = failed
		}
		w.setStatus("Saved.", false)
		if len(a.failed) > 0 {
			w.setStatus("Saved, but another program has the hotkey "+strings.Join(a.failed, " and ")+"; choose another.", true)
		}
	}
	w.updateNow()
	return err == nil && a.problem == ""
}

// commandEdited reports that the command says something that is not saved.
func (w *mainWindow) commandEdited() bool {
	f, custom := appFormOf(w.app.saved), len(terminalChoices)-1
	return w.app.loaded && comboIndex(w.hwnd, idAppTerminal) == custom &&
		(f.terminal != custom || strings.TrimSpace(windowText(control(w.hwnd, idAppCommand))) != strings.TrimSpace(f.command))
}

// leaveCommand saves the command before the page is left, or asks whether to
// leave one that cannot be saved. It reports whether the page may be left.
func (w *mainWindow) leaveCommand() bool {
	if !w.commandEdited() || w.appChanged(idAppCommand) {
		return true
	}
	if messageBoxOwned(w.hwnd, "The command Connect opens cannot be saved: "+w.app.problem+"\n\nLeave it as it was?", mbYesNo|windows.MB_ICONQUESTION) == idYes {
		w.loadApp()
		return true
	}
	w.openSetting(idAppCommand)
	return false
}

// nowCommand handles a notification from one of the settings that act at
// once, reporting whether it was one.
func (w *mainWindow) nowCommand(id, code uint16) bool {
	switch id {
	case idAskMode, idAppLock, idAppUnlock, idAppTerminal, idAppMobaOpen:
		if code != cbnSelChange {
			return true
		}
	case idAppCommand:
		if code != enKillFocus || !w.commandEdited() || w.leaving {
			return true
		}
	case idAskHello, idAskGrants, idNoteOn, idNoteMarked, idNoteCert, idCygwinCopy, idAppPuTTY, idAppUpdates, idAppFlash, idAppMoba, idAppWSL:
		if code != bnClicked {
			return true
		}
	default:
		return false
	}
	switch id {
	case idAskMode, idAskHello:
		w.approvalChanged()
	case idAskGrants:
		w.showGrants()
	case idCygwinCopy:
		if err := osCopy(cygwinLine(w.settings.edit)); err != nil {
			w.setStatus("Could not copy the line: "+err.Error(), true)
		} else {
			w.setStatus("Copied the line for Git Bash.", false)
		}
	case idNoteOn, idNoteMarked, idNoteCert:
		p := w.t.notifyPolicy()
		p.On, p.MarkedOnly, p.CertExpiry = w.checked(idNoteOn), w.checked(idNoteMarked), w.checked(idNoteCert)
		w.t.setNotifyPolicy(p)
		w.setStatus("Saved.", false)
		w.updateNow()
	default:
		w.appChanged(id)
	}
	return true
}

// updateNow enables what there is a use for, and says what is wrong, in the
// categories that act at once.
func (w *mainWindow) updateNow() {
	a := &w.app
	enable := func(id int, on bool) { procEnableWindow.Call(control(w.hwnd, id), boolArg(on)) }
	p := w.t.notifyPolicy()
	w.setCheck(idNoteOn, p.On)
	w.setCheck(idNoteMarked, p.MarkedOnly)
	w.setCheck(idNoteCert, p.CertExpiry)
	enable(idNoteMarked, p.On)
	for _, id := range []int{idAppLock, idAppUnlock, idAppTerminal, idAppPuTTY, idAppFlash, idAppMoba, idAppWSL} {
		enable(id, a.loaded)
	}
	enable(idAppMobaOpen, a.loaded && w.checked(idAppMoba))
	enable(idAppUpdates, a.loaded && !packaged()) // the Store does that
	enable(idAppCommand, a.loaded && comboIndex(w.hwnd, idAppTerminal) == len(terminalChoices)-1)
	enable(idAskGrants, !w.busy)
	w.updateWSL()
	enable(idCygwinCopy, w.settings.loaded && w.settings.edit.CygwinSocket)
	for _, c := range []struct {
		id     uint16
		hotkey string
	}{{idAppLockCaption, a.saved.HotkeyLock}, {idAppUnlockCaption, a.saved.HotkeyUnlock}, {idAppCommandCaption, ""}} {
		text := w.nowProblem(c.id, c.hotkey)
		if text == "" {
			text = atOnceCaptions[c.id]
		}
		w.setCaption(c.id, text)
	}
	w.setCaption(idAskModeCaption, askModeCaption(w.askMode, w.restartPending))
}

// nowProblem is what is wrong with the setting caption is under, or "".
func (w *mainWindow) nowProblem(caption uint16, hotkey string) string {
	if w.app.problem != "" && w.app.caption == caption {
		return w.app.problem
	}
	if hotkey != "" {
		for _, f := range w.app.failed {
			if f == hotkeyLabel(hotkey) {
				return "Another program has " + f + ". Choose another."
			}
		}
	}
	return ""
}

// nowWrong reports that the caption id says what is wrong.
func (w *mainWindow) nowWrong(id uint16) bool {
	switch id {
	case idAppLockCaption:
		return w.nowProblem(id, w.app.saved.HotkeyLock) != ""
	case idAppUnlockCaption:
		return w.nowProblem(id, w.app.saved.HotkeyUnlock) != ""
	case idAppCommandCaption:
		return w.nowProblem(id, "") != ""
	}
	return false
}

// setCaption sets a caption that wraps, whose colour may change with it.
func (w *mainWindow) setCaption(id uint16, text string) {
	h := control(w.hwnd, int(id))
	changed := windowText(h) != text
	setText(h, text)
	procRedrawWindow.Call(h, 0, 0, rdwInvalidate|rdwErase)
	if changed && (w.settingsProblemAt(h) != nil || w.nowWrong(id)) {
		announce(h) // only what is wrong: the rest is read with its setting
	}
}

// updateCategories says in the list which category is not saved.
func (w *mainWindow) updateCategories() {
	f := &w.settings
	edited := [2]bool{}
	if f.loaded {
		edited = editedCategories(f.saved, f.edit)
	}
	list := control(w.hwnd, idCatList)
	for i := range categories {
		label := categoryLabel(i, edited)
		if w.catLabels[i] == label {
			continue // setting it again would repaint, and flicker
		}
		w.catLabels[i] = label
		p, _ := windows.UTF16PtrFromString(label)
		item := lvItem{mask: lvifText, text: p}
		procSendMessageW.Call(list, lvmSetItemTextW, uintptr(i), uintptr(unsafe.Pointer(&item)))
	}
}

// askRevoke lists remembered approvals and offers to revoke them. It opens a
// dialog, so it is not for the window's thread.
func askRevoke(hwnd uintptr, lines []string) (revoke bool, err error) {
	text, height := grantsMessage(lines)
	_, button, err := promptInput(hwnd, inputSpec{title: "Remembered approvals", message: text, lines: height,
		okLabel: "Revoke all", cancelLabel: "Close", noField: true, cancelDefault: true})
	return button == idOK, err
}

var errNoAgent = errors.New("the agent is not running")
