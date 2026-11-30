package tray

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	mfChecked = 0x0008
	mfPopup   = 0x0010
)

// osTrackMenu shows a menu and returns the command chosen, or 0. A variable
// for tests: the menu takes over the thread until it closes.
var osTrackMenu = func(menu uintptr, flags uint32, x, y int32, hwnd uintptr) uint16 {
	cmd, _, _ := procTrackPopupMenu.Call(menu, uintptr(flags), uintptr(x), uintptr(y), 0, hwnd, 0)
	return uint16(cmd)
}

// buildMenu makes a popup menu of items. Destroying it destroys its submenus.
func buildMenu(items []menuItem) uintptr {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return 0
	}
	for _, it := range items {
		if it.text == "" {
			procAppendMenuW.Call(menu, mfSeparator, 0, 0)
			continue
		}
		flags, id := uintptr(mfString), uintptr(it.id)
		if it.off {
			flags |= mfGrayed
		}
		if it.checked {
			flags |= mfChecked
		}
		if it.children != nil {
			sub := buildMenu(it.children)
			if sub == 0 {
				continue
			}
			flags, id = flags|mfPopup, sub
		}
		p, _ := windows.UTF16PtrFromString(it.text)
		procAppendMenuW.Call(menu, flags, id, uintptr(unsafe.Pointer(p)))
	}
	return menu
}

// popUp shows items at a place on the screen and returns the command chosen,
// or 0.
func (w *mainWindow) popUp(items []menuItem, flags uint32, x, y int32) uint16 {
	menu := buildMenu(items)
	if menu == 0 {
		return 0
	}
	defer procDestroyMenu.Call(menu)
	return osTrackMenu(menu, flags|tpmReturnCmd, x, y, w.hwnd)
}

// dropMenu shows items under the button id.
func (w *mainWindow) dropMenu(id int, items []menuItem) uint16 {
	var r [4]int32
	procGetWindowRect.Call(control(w.hwnd, id), uintptr(unsafe.Pointer(&r)))
	return w.popUp(items, 0, r[0], r[3])
}

func (w *mainWindow) keyMenus() keyMenus {
	k := keyMenus{state: w.state, sel: w.selected(), actions: w.actions(), busy: w.busy}
	k.notify = k.sel != nil && w.t.notifyPolicy().Marked[k.sel.Fingerprint]
	return k
}

// fromMenu has the user choose from a menu about the selected key, and does
// it. The agent may be looked at while the menu is open: what was chosen is
// then not done to another key, nor a check mark flipped that has changed.
func (w *mainWindow) fromMenu(show func(keyMenus) uint16) {
	k, fp := w.keyMenus(), w.selectedFp()
	switch cmd := show(k); {
	case cmd == 0:
	case fp != w.selectedFp():
		w.setStatus("The keys changed while the menu was open, so nothing was done. Try again.", true)
	case cmd == idMenuConfirm:
		w.setConfirm(!k.state.Policies[fp].Confirm)
	case cmd == idMenuNotify:
		w.setNotify(!k.notify)
	default:
		w.command(cmd)
	}
}

// contextMenu shows the selected key's actions at the pointer, or for the
// keyboard (pos -1) by the selected row.
func (w *mainWindow) contextMenu(pos uintptr) {
	if w.selected() == nil {
		return
	}
	list := control(w.hwnd, idMainList)
	var pt [2]int32
	if int32(pos) == -1 {
		r := [4]int32{lvirSelectBounds}
		i, _, _ := procSendMessageW.Call(list, lvmGetNextItem, ^uintptr(0), lvniSelected)
		procSendMessageW.Call(list, lvmGetItemRect, i, uintptr(unsafe.Pointer(&r)))
		pt = [2]int32{r[0] + int32(scale(24, w.ui.dpi)), r[3]}
		procClientToScreen.Call(list, uintptr(unsafe.Pointer(&pt)))
	} else {
		pt = [2]int32{int32(int16(pos)), int32(int16(pos >> 16))}
	}
	w.fromMenu(func(k keyMenus) uint16 { return w.popUp(k.context(), tpmRightButton, pt[0], pt[1]) })
}
