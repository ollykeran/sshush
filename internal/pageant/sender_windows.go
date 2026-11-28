package pageant

import (
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Who sent a request. The library keeps the message to itself, so the window
// is subclassed to see it first. A sender is meant to pass its window with
// WM_COPYDATA, but PuTTY and what is built from it pass none. They do name
// their shared memory after the thread asking, so it is that that tells.

var (
	procSetWindowLongPtrW    = user32.NewProc("SetWindowLongPtrW")
	procCallWindowProcW      = user32.NewProc("CallWindowProcW")
	procGetProcessIdOfThread = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessIdOfThread")
)

const (
	wmCopyData = 0x004A
	// mapPrefix is what PuTTY's shared memory is named, before the thread's
	// id in hex.
	mapPrefix = "PageantRequest"
)

// copyData is COPYDATASTRUCT.
type copyData struct {
	_    uintptr // dwData
	size uint32
	data *byte
}

// senderPID is the process whose request is being answered. Only the window's
// thread uses it, which is where the request handler runs.
var senderPID uint32

// previousProc is the library's window procedure.
var previousProc uintptr

// watchSenders has senderPID set for every request hwnd gets from now on. The
// window must be this process's own.
func watchSenders(hwnd uintptr) {
	// Read before it is replaced: a message may arrive in between.
	const gwlpWndProc = ^uintptr(3) // -4
	get := user32.NewProc("GetWindowLongPtrW")
	previousProc, _, _ = get.Call(hwnd, gwlpWndProc)
	if previousProc == 0 {
		return
	}
	procSetWindowLongPtrW.Call(hwnd, gwlpWndProc, windows.NewCallback(func(hwnd, msg, wParam, lParam uintptr) uintptr {
		if msg == wmCopyData {
			senderPID = senderOf(wParam, *(**copyData)(unsafe.Pointer(&lParam)))
		}
		r, _, _ := procCallWindowProcW.Call(previousProc, hwnd, msg, wParam, lParam)
		return r
	}))
}

// senderOf is the process that sent cd with the window sender, or 0.
func senderOf(sender uintptr, cd *copyData) uint32 {
	var pid uint32
	if sender != 0 {
		procGetWindowThreadProcessId.Call(sender, uintptr(unsafe.Pointer(&pid)))
	}
	if pid != 0 || cd == nil || cd.data == nil || cd.size == 0 || cd.size > 256 {
		return pid
	}
	name, _, _ := strings.Cut(string(unsafe.Slice(cd.data, cd.size)), "\x00")
	thread, ok := threadOf(name)
	if !ok {
		return 0
	}
	h, err := windows.OpenThread(windows.THREAD_QUERY_LIMITED_INFORMATION, false, thread)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(h)
	r, _, _ := procGetProcessIdOfThread.Call(uintptr(h))
	return uint32(r)
}

// threadOf is the thread id in the name of a request's shared memory.
func threadOf(name string) (uint32, bool) {
	hex, ok := strings.CutPrefix(name, mapPrefix)
	if !ok {
		return 0, false
	}
	id, err := strconv.ParseUint(hex, 16, 32)
	return uint32(id), err == nil && id != 0
}
