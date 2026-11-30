package tray

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// Key files can be dropped on the main window, and a long list of keys
// filtered.

var (
	procDragAcceptFiles = shell32.NewProc("DragAcceptFiles")
	procDragQueryFileW  = shell32.NewProc("DragQueryFileW")
	procDragFinish      = shell32.NewProc("DragFinish")
)

const wmDropFiles = 0x0233

// dropped adds the key files of the drop, an HDROP.
func (w *mainWindow) dropped(drop uintptr) {
	defer procDragFinish.Call(drop)
	n, _, _ := procDragQueryFileW.Call(drop, 0xFFFFFFFF, 0, 0)
	var paths []string
	for i := range n {
		size, _, _ := procDragQueryFileW.Call(drop, i, 0, 0)
		buf := make([]uint16, size+1)
		procDragQueryFileW.Call(drop, i, uintptr(unsafe.Pointer(&buf[0])), size+1)
		paths = append(paths, windows.UTF16ToString(buf))
	}
	paths = droppedKeys(paths, isDir)
	switch {
	case w.busy:
		return
	case !w.actions().Add:
		w.setStatus("Keys cannot be added now: the agent is not running, or the vault is locked.", true)
	case len(paths) == 0:
		w.setStatus("There is no private key file among those.", true)
	default:
		procSetForegroundWindow.Call(w.hwnd)
		w.addFrom(func() ([]string, error) { return paths, nil })
	}
}

// filtered reports whether the list has enough keys to be filtered.
func (w *mainWindow) filtered() bool { return len(w.state.Rows()) > filterFrom }

// filter is what to filter the list by.
func (w *mainWindow) filter() string {
	if !w.filtered() {
		return ""
	}
	return windowText(control(w.hwnd, idMainFilter))
}

// filterChanged shows the keys that match the filter.
func (w *mainWindow) filterChanged() {
	keep := ""
	if sel := w.selected(); sel != nil {
		keep = sel.Fingerprint
	}
	w.fill(keep)
	w.updateButtons()
}
