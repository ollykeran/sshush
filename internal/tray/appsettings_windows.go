package tray

import (
	"fmt"
	goruntime "runtime"
	"strings"
	"sync"

	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/runtime"
	"golang.org/x/sys/windows"
)

// appDialog is the open More settings window's state, which belongs to its
// thread.
var appDialog struct {
	sync.Mutex
	t            *tray
	lock, unlock []string // what the hotkeys' drop-downs offer
	saved        bool
	failed       []string // the hotkeys that cannot be had
}

var appDialogProc uintptr

// Not where it is declared: the procedure leads back to what uses it.
func init() { appDialogProc = windows.NewCallback(appProc) }

// moreSettings shows the More settings window over the main one until it is
// closed.
func (w *mainWindow) moreSettings() {
	if w.busy || !w.leaveSettings() {
		return // both write the same file
	}
	w.run("More settings…", func() opResult {
		d := &appDialog
		d.Lock()
		defer d.Unlock()
		goruntime.LockOSThread()
		defer goruntime.UnlockOSThread()
		d.t, d.saved, d.failed = w.t, false, nil
		r, e := runTemplate(w.hwnd, appSettingsTemplate(), appDialogProc)
		switch {
		case r == -1:
			return opResult{err: fmt.Errorf("could not open the settings: %w", e)}
		case len(d.failed) > 0:
			return opResult{err: fmt.Errorf("saved, but another program has the hotkey %s; choose another", strings.Join(d.failed, " and "))}
		case d.saved:
			return opResult{status: settingsSavedStatus(false)}
		}
		return opResult{}
	})
}

func appInit(hwnd uintptr) {
	d := &appDialog
	c, err := config.ReadTray(runtime.ConfigPathDefault())
	if err != nil {
		setText(control(hwnd, idError), oneLine(err.Error()))
		procEnableWindow.Call(control(hwnd, idOK), 0)
	}
	d.lock, d.unlock = hotkeyChoices(lockHotkeys, c.HotkeyLock), hotkeyChoices(unlockHotkeys, c.HotkeyUnlock)
	hotkeyCombo := func(id int, choices []string, current string) {
		var labels []string
		sel := 0
		for i, h := range choices {
			labels = append(labels, hotkeyLabel(h))
			if h == current {
				sel = i
			}
		}
		fillCombo(control(hwnd, id), labels, sel)
	}
	hotkeyCombo(idAppLock, d.lock, c.HotkeyLock)
	hotkeyCombo(idAppUnlock, d.unlock, c.HotkeyUnlock)
	var labels []string
	for _, t := range terminalChoices {
		labels = append(labels, t.label)
	}
	index, command := terminalChoice(c.Terminal)
	fillCombo(control(hwnd, idAppTerminal), labels, index)
	if command == "" {
		command = "alacritty -e ssh %h"
	}
	setText(control(hwnd, idAppCommand), command)
	wizardCheck(hwnd, idAppPuTTY, c.PuTTY)
	wizardCheck(hwnd, idAppUpdates, c.CheckUpdates)
	wizardCheck(hwnd, idAppFlash, c.FlashOnUse)
	if packaged() {
		procEnableWindow.Call(control(hwnd, idAppUpdates), 0) // the Store does that
	}
	appChanged(hwnd)
}

func comboIndex(hwnd uintptr, id int) int {
	r, _, _ := procSendMessageW.Call(control(hwnd, id), cbGetCurSel, 0, 0)
	return int(int32(r))
}

// appChanged enables what there is a use for.
func appChanged(hwnd uintptr) {
	custom := comboIndex(hwnd, idAppTerminal) == len(terminalChoices)-1
	procEnableWindow.Call(control(hwnd, idAppCommand), boolArg(custom))
}

// appSave saves what the window says, and reports whether it did.
func appSave(hwnd uintptr) bool {
	d := &appDialog
	chosen := func(id int, choices []string) string {
		if i := comboIndex(hwnd, id); i >= 0 && i < len(choices) {
			return choices[i]
		}
		return ""
	}
	c, problem := appForm{
		lock: chosen(idAppLock, d.lock), unlock: chosen(idAppUnlock, d.unlock),
		terminal: comboIndex(hwnd, idAppTerminal), command: windowText(control(hwnd, idAppCommand)),
		putty: wizardChecked(hwnd, idAppPuTTY), updates: wizardChecked(hwnd, idAppUpdates), flash: wizardChecked(hwnd, idAppFlash),
	}.settings()
	if problem == "" {
		if err := config.WriteTrayToPath(runtime.ConfigPathDefault(), c); err != nil {
			problem = oneLine(err.Error())
		}
	}
	if problem != "" {
		setText(control(hwnd, idError), problem)
		return false
	}
	d.saved, d.failed = true, d.t.readTrayConfig()
	return true
}

func appProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmInitDialog:
		themeWindow(hwnd)
		appInit(hwnd)
		procSetForegroundWindow.Call(hwnd)
		procSetFocus.Call(control(hwnd, idAppLock))
		return 0

	case wmCtlColorStatic, wmCtlColorDlg, wmCtlColorBtn, wmCtlColorEdit, wmCtlColorListBox:
		return themedCtlColor(msg, wParam, msg == wmCtlColorStatic && lParam == control(hwnd, idError))

	case wmThemeChanged:
		applyWindowTheme(hwnd)
		return 1

	case wmDestroy:
		unthemeWindow(hwnd)
		return 0

	case wmCommand:
		id, code := wParam&0xFFFF, (wParam>>16)&0xFFFF
		switch {
		case id == idAppTerminal && code == cbnSelChange:
			appChanged(hwnd)
		case code != bnClicked:
		case id == idCancel: // also Esc and the close button
			procEndDialog.Call(hwnd, idCancel)
		case id == idOK:
			if appSave(hwnd) {
				procEndDialog.Call(hwnd, idOK)
			}
		}
		return 1
	}
	return 0
}
