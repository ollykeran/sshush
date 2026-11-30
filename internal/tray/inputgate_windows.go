package tray

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procInSendMessageEx = user32.NewProc("InSendMessageEx")
	approvalHookProc    uintptr
)

func init() { approvalHookProc = windows.NewCallback(approvalHook) }

const (
	whGetMessage = 3
	pmRemove     = 1
)

var approvalAllowIDs = [...]uint16{idApproveOnce, idApproveTimed, idApproveUntilLock}

// hookApproval has the gate told of this thread's messages until the returned
// function is called. Should it fail, nothing is taken for the user's input,
// so Allow is refused.
func hookApproval() func() {
	hook, _, _ := procSetWindowsHookExW.Call(whGetMessage, approvalHookProc, 0, uintptr(windows.GetCurrentThreadId()))
	return func() {
		if hook != 0 {
			procUnhookWindowsHookEx.Call(hook)
		}
	}
}

// approvalHook is the hook: it sees each message as it is taken off the queue.
func approvalHook(code, wParam, lParam uintptr) uintptr {
	d := &approvalDialog
	if hwnd := d.hwnd.Load(); int32(code) >= 0 && wParam == pmRemove && hwnd != 0 {
		m := *(**struct {
			hwnd           uintptr
			msg            uint32
			wParam, lParam uintptr
		})(unsafe.Pointer(&lParam))
		in := inputMsg{msg: m.msg, wParam: m.wParam, user: inputFromDevice()}
		for _, id := range approvalAllowIDs {
			if b := control(hwnd, int(id)); b != 0 && b == m.hwnd {
				in.target = id
			}
		}
		if m.msg == msgLButtonUp && !inClient(m.hwnd, m.lParam) {
			in.target = 0 // let go of elsewhere, which presses nothing
		}
		d.gate.see(in, func(letter uintptr) uint16 {
			for _, id := range approvalAllowIDs {
				if b := control(hwnd, int(id)); b != 0 && mnemonicOf(buttonLabel(b)) == letter {
					return id
				}
			}
			return 0
		})
	}
	r, _, _ := procCallNextHookEx.Call(0, code, wParam, lParam)
	return r
}

func buttonLabel(hwnd uintptr) string {
	var buf [64]uint16
	n, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return windows.UTF16ToString(buf[:n])
}

// inClient reports whether a mouse message's position is inside hwnd.
func inClient(hwnd, pos uintptr) bool {
	var r struct{ left, top, right, bottom int32 }
	procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&r)))
	x, y := int32(int16(pos&0xFFFF)), int32(int16(pos>>16&0xFFFF))
	return x >= 0 && y >= 0 && x < r.right && y < r.bottom
}

// inputFromDevice reports whether the message just taken off the queue is
// input from a device: not what another program posted or injected.
func inputFromDevice() bool {
	var source struct{ device, origin uint32 }
	r, _, _ := procGetCurrentInputMessageSource.Call(uintptr(unsafe.Pointer(&source)))
	return osInputIsUsers(r != 0, source.origin)
}

// inputIsUsers decides for inputFromDevice.
func inputIsUsers(known bool, origin uint32) bool {
	return known && (origin == inputHardware || origin == inputSystem)
}

func foregroundWindow() uintptr {
	fg, _, _ := procGetForegroundWindow.Call()
	return fg
}

// userInput reports whether the command being handled is a click or key press
// of the button id from a device, made in hwnd, which has the focus: not one
// another program sent or injected.
func userInput(hwnd uintptr, id uint16) bool {
	if sent, _, _ := procInSendMessageEx.Call(0); sent != 0 {
		return false // from another thread
	}
	return approvalDialog.gate.take(id) && osForeground() == hwnd
}
