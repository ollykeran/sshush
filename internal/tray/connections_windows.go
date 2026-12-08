package tray

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// initConnections makes the Connections page's list ready.
func (w *mainWindow) initConnections() {
	list := control(w.hwnd, idConnList)
	style := uintptr(lvsExFullRowSelect | lvsExDoubleBuffer)
	procSendMessageW.Call(list, lvmSetExtendedStyle, style, style)
	for i, name := range connectionsColumns {
		text, _ := windows.UTF16PtrFromString(name)
		col := lvColumn{mask: lvcfText | lvcfWidth, cx: 80, text: text}
		procSendMessageW.Call(list, lvmInsertColumnW, uintptr(i), uintptr(unsafe.Pointer(&col)))
	}
	w.fillConnections()
}

// fillConnections shows what there is to connect to that matches the filter,
// keeping the row that was selected.
func (w *mainWindow) fillConnections() {
	list := control(w.hwnd, idConnList)
	keep := ""
	if i := w.connSelected(); i >= 0 {
		keep = w.conns[i].id()
	}
	var all []connection
	if src := w.t.connectSources(); src != nil {
		all = connectionsOf(*src, w.t.activity.recentHosts())
	}
	w.connAll, w.conns = all, connectionsMatching(all, windowText(control(w.hwnd, idConnFilter)))
	selected := -1
	procSendMessageW.Call(list, wmSetRedraw, 0, 0)
	procSendMessageW.Call(list, lvmDeleteAllItems, 0, 0)
	for i, c := range w.conns {
		if c.id() == keep {
			selected = i
		}
		for col, text := range connectionRow(c) {
			p, err := windows.UTF16PtrFromString(text)
			if err != nil {
				continue
			}
			item := lvItem{mask: lvifText, item: int32(i), subItem: int32(col), text: p}
			msg := uintptr(lvmSetItemTextW)
			index := uintptr(i)
			if col == 0 {
				msg, index = lvmInsertItemW, 0
			}
			procSendMessageW.Call(list, msg, index, uintptr(unsafe.Pointer(&item)))
		}
	}
	for i := range connectionsColumns {
		procSendMessageW.Call(list, lvmSetColumnWidth, uintptr(i), lvscwAutosizeHeader)
	}
	if selected < 0 && len(w.conns) > 0 {
		selected = 0
	}
	if selected >= 0 {
		item := lvItem{state: lvisSelected | lvisFocused, stateMask: lvisSelected | lvisFocused}
		procSendMessageW.Call(list, lvmSetItemState, uintptr(selected), uintptr(unsafe.Pointer(&item)))
		procSendMessageW.Call(list, lvmEnsureVisible, uintptr(selected), 0)
	}
	procSendMessageW.Call(list, wmSetRedraw, 1, 0)
	procRedrawWindow.Call(list, 0, 0, rdwInvalidate|rdwErase)
	procEnableWindow.Call(control(w.hwnd, idConnOpen), boolArg(selected >= 0))
	w.connectionsSaid()
}

// connectionsSaid puts what the page has to say on the status line, unless
// something has just been done.
func (w *mainWindow) connectionsSaid() {
	if w.page != pageConnections || w.busy || w.connNote {
		return
	}
	switch {
	case len(w.connAll) == 0 && w.t.connectSources() == nil:
		w.setStatus("Reading your ssh config and saved sessions…", false)
	case len(w.connAll) == 0:
		w.setStatus(connectionsEmpty(w.t.trayConfig()), false)
	default:
		w.setStatus(connectionsStatus(len(w.connAll), len(w.conns)), false)
	}
}

// connSelected is the index in w.conns of the selected row, or -1.
func (w *mainWindow) connSelected() int {
	r, _, _ := procSendMessageW.Call(control(w.hwnd, idConnList), lvmGetNextItem, ^uintptr(0), lvniSelected)
	if i := int(int32(r)); i >= 0 && i < len(w.conns) {
		return i
	}
	return -1
}

// connectionsCommand handles a notification from one of the Connections
// page's controls, reporting whether it was one.
func (w *mainWindow) connectionsCommand(id, code uint16) bool {
	if !connectionsPage[id] {
		return false
	}
	switch {
	case id == idConnFilter && code == enChange:
		w.connNote = false
		w.fillConnections()
	case code != bnClicked:
	case id == idConnRefresh:
		w.connNote = false
		w.t.connectChanged()
		w.t.reaskWSLHosts()
		w.fillConnections()
	case id == idConnOpen:
		w.openConnection()
	}
	return true
}

// connectionsNotify handles a notification from the list.
func (w *mainWindow) connectionsNotify(code uint32, lParam uintptr) uintptr {
	switch code {
	case lvnItemChanged:
		procEnableWindow.Call(control(w.hwnd, idConnOpen), boolArg(w.connSelected() >= 0))
	case nmDblClk:
		w.openConnection()
	case lvnKeyDown:
		if (*(**nmLVKeyDown)(unsafe.Pointer(&lParam))).vkey == vkF5 {
			w.connectionsCommand(idConnRefresh, bnClicked)
		}
	}
	return 0
}

// openConnection opens the selected row, in a window of its own.
func (w *mainWindow) openConnection() {
	i := w.connSelected()
	if i < 0 {
		w.setStatus("Select what to connect to.", false)
		return
	}
	c := w.conns[i]
	args, dropped, err := openCommand(w.t.trayConfig(), c, lookProgram)
	if err == nil {
		err = osStart(args)
	}
	w.connNote = true
	switch {
	case err != nil:
		w.setStatus("Could not open "+c.Name+": "+oneLine(err.Error()), true)
	case len(dropped) > 0:
		w.setStatus("Opened "+c.Name+" without what ssh cannot be told: "+strings.Join(dropped, ", ")+".", false)
	default:
		w.setStatus("Opened "+c.Name+" ("+c.tag()+") in a window of its own.", false)
	}
}
