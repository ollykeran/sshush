package autolock

import (
	"context"
	"fmt"
	goruntime "runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows tells a window when the session locks and when the PC is about to
// sleep, so there is one, hidden, on a thread of its own. It is an ordinary
// top-level window rather than a message-only one: those do not get
// WM_POWERBROADCAST. It is not the Pageant window, which a library owns and
// which is there only with Pageant emulation on. Time without input is read
// with GetLastInputInfo.

var (
	user32                               = windows.NewLazySystemDLL("user32.dll")
	wtsapi32                             = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSRegisterSessionNotification   = wtsapi32.NewProc("WTSRegisterSessionNotification")
	procWTSUnRegisterSessionNotification = wtsapi32.NewProc("WTSUnRegisterSessionNotification")
	procRegisterClassExW                 = user32.NewProc("RegisterClassExW")
	procCreateWindowExW                  = user32.NewProc("CreateWindowExW")
	procDestroyWindow                    = user32.NewProc("DestroyWindow")
	procDefWindowProcW                   = user32.NewProc("DefWindowProcW")
	procGetMessageW                      = user32.NewProc("GetMessageW")
	procDispatchMessageW                 = user32.NewProc("DispatchMessageW")
	procPostMessageW                     = user32.NewProc("PostMessageW")
	procPostQuitMessage                  = user32.NewProc("PostQuitMessage")
	procGetLastInputInfo                 = user32.NewProc("GetLastInputInfo")
	procGetTickCount                     = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetTickCount")
)

const (
	wmDestroy            = 0x0002
	wmClose              = 0x0010
	wmPowerBroadcast     = 0x0218
	wmWTSSessionChange   = 0x02B1
	wtsConsoleDisconnect = 0x2 // switched to another user
	wtsRemoteDisconnect  = 0x4
	wtsSessionLock       = 0x7
	pbtAPMSuspend        = 0x4
	notifyForThisSession = 0
)

// wndClassEx is WNDCLASSEXW.
type wndClassEx struct {
	size       uint32
	style      uint32
	wndProc    uintptr
	clsExtra   int32
	wndExtra   int32
	instance   windows.Handle
	icon       windows.Handle
	cursor     windows.Handle
	background windows.Handle
	menuName   *uint16
	className  *uint16
	iconSm     windows.Handle
}

// winMsg is MSG.
type winMsg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      [2]int32
	private uint32
}

// lastInputInfo is LASTINPUTINFO.
type lastInputInfo struct {
	size uint32
	time uint32
}

// current is where the window procedure takes what it is told; there is one
// window at a time.
var (
	current       atomic.Pointer[func(Event)]
	registerClass = sync.OnceValues(func() (*uint16, error) {
		name, err := windows.UTF16PtrFromString("sshush-autolock")
		if err != nil {
			return nil, err
		}
		wc := wndClassEx{wndProc: windows.NewCallback(windowProc), className: name}
		wc.size = uint32(unsafe.Sizeof(wc))
		if r, _, e := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
			return nil, e
		}
		return name, nil
	})
)

type source struct{}

// NewSource watches this Windows session.
func NewSource() Source { return source{} }

// Idle is how long since the last keyboard or mouse input in this session.
func (source) Idle() time.Duration {
	info := lastInputInfo{size: uint32(unsafe.Sizeof(lastInputInfo{}))}
	if r, _, _ := procGetLastInputInfo.Call(uintptr(unsafe.Pointer(&info))); r == 0 {
		return 0
	}
	now, _, _ := procGetTickCount.Call()
	// Both are milliseconds since boot, in 32 bits; the subtraction wraps
	// correctly across the 49.7-day rollover.
	d := uint32(now) - info.time
	if d > 1<<31 {
		return 0 // input came between the two readings
	}
	return time.Duration(d) * time.Millisecond
}

func (source) Watch(ctx context.Context, event func(Event)) error {
	goruntime.LockOSThread()
	defer goruntime.UnlockOSThread()
	class, err := registerClass()
	if err != nil {
		return fmt.Errorf("register the auto-lock window: %w", err)
	}
	current.Store(&event)
	defer current.Store(nil)
	hwnd, _, e := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(class)), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	if hwnd == 0 {
		return fmt.Errorf("make the auto-lock window: %w", e)
	}
	stop := context.AfterFunc(ctx, func() { procPostMessageW.Call(hwnd, wmClose, 0, 0) })
	defer stop()
	if r, _, e := procWTSRegisterSessionNotification.Call(hwnd, notifyForThisSession); r == 0 {
		procDestroyWindow.Call(hwnd)
		return fmt.Errorf("ask to be told when Windows locks: %w", e)
	}
	defer procWTSUnRegisterSessionNotification.Call(hwnd)
	var m winMsg
	for {
		r, _, e := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		switch int32(r) {
		case 0:
			return nil
		case -1:
			return fmt.Errorf("auto-lock window: %w", e)
		}
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func windowProc(hwnd, message, wParam, lParam uintptr) uintptr {
	tell := func(e Event) {
		if f := current.Load(); f != nil {
			(*f)(e)
		}
	}
	switch message {
	case wmWTSSessionChange:
		switch wParam {
		case wtsSessionLock, wtsConsoleDisconnect, wtsRemoteDisconnect:
			tell(SessionLock)
		}
		return 0
	case wmPowerBroadcast:
		// Before returning: Windows sleeps soon after this message is
		// answered.
		if wParam == pbtAPMSuspend {
			tell(Suspend)
		}
		return 1
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, message, wParam, lParam)
	return r
}
