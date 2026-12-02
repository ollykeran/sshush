package tray

import (
	goruntime "runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// accNames names controls for screen readers where what a control shows does
// not say enough. It is Windows' dynamic annotation, IAccPropServices. It
// belongs to the window's thread. Without it, controls go by what they show.
type accNames struct {
	obj   *accPropServices
	named []uintptr
	lives []uintptr
	com   bool
}

type accPropServices struct{ vtbl *[11]uintptr }

// Places in IAccPropServices' table.
const (
	accRelease         = 2
	accSetHwndProp     = 6
	accSetHwndPropStr  = 7
	accClearHwndProps  = 9
	objidClient        = 0xFFFFFFFC
	clsctxInprocServer = 1

	liveRegionChanged = 0x8019 // EVENT_OBJECT_LIVEREGIONCHANGED
	livePolite        = 1
	vtI4              = 3
)

var (
	procCoCreateInstance = windows.NewLazySystemDLL("ole32.dll").NewProc("CoCreateInstance")
	clsidAccPropServices = windows.GUID{Data1: 0xB5F8350B, Data2: 0x0548, Data3: 0x48B1, Data4: [8]byte{0xA6, 0xEE, 0x88, 0xBD, 0x00, 0xB4, 0xA5, 0xE7}}
	iidAccPropServices   = windows.GUID{Data1: 0x6E26E776, Data2: 0x04F0, Data3: 0x495D, Data4: [8]byte{0x80, 0xE4, 0x33, 0x30, 0x35, 0x2E, 0x31, 0x69}}
	propidAccName        = windows.GUID{Data1: 0x608D3DF8, Data2: 0x8128, Data3: 0x4AA7, Data4: [8]byte{0xA4, 0x28, 0xF5, 0x5E, 0x49, 0x26, 0x72, 0x91}}
	propidLiveSetting    = windows.GUID{Data1: 0xC12BCD8E, Data2: 0x2A8E, Data3: 0x4950, Data4: [8]byte{0x8A, 0xE7, 0x36, 0x25, 0x11, 0x1D, 0x58, 0xEB}}

	procNotifyWinEvent  = user32.NewProc("NotifyWinEvent")
	procIsWindowVisible = user32.NewProc("IsWindowVisible")
)

func newAccNames() *accNames {
	a := &accNames{com: windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED) == nil}
	r, _, _ := procCoCreateInstance.Call(uintptr(unsafe.Pointer(&clsidAccPropServices)), 0, clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidAccPropServices)), uintptr(unsafe.Pointer(&a.obj)))
	if r != 0 {
		a.obj = nil
	}
	return a
}

// set names a control, and reports whether it could.
func (a *accNames) set(hwnd uintptr, name string) bool {
	if a == nil || a.obj == nil || hwnd == 0 {
		return false
	}
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false
	}
	args := []uintptr{uintptr(unsafe.Pointer(a.obj)), hwnd, objidClient, 0}
	// The property's GUID is passed by value: on amd64 that is the address of
	// one, here the variable, which does not move; on arm64, two registers.
	if goruntime.GOARCH == "arm64" {
		words := *(*[2]uintptr)(unsafe.Pointer(&propidAccName))
		args = append(args, words[0], words[1])
	} else {
		args = append(args, uintptr(unsafe.Pointer(&propidAccName)))
	}
	args = append(args, uintptr(unsafe.Pointer(p)))
	r, _, _ := syscall.SyscallN(a.obj.vtbl[accSetHwndPropStr], args...)
	goruntime.KeepAlive(p)
	if r != 0 {
		return false
	}
	a.named = append(a.named, hwnd)
	return true
}

// accVariant is a VARIANT that holds a VT_I4.
type accVariant struct {
	vt, _, _, _ uint16
	val         int64
	_           uint64
}

// live makes a control one whose changes a screen reader says when announce
// tells it of them, after what it is saying. It reports whether it could.
func (a *accNames) live(hwnd uintptr) bool {
	if a == nil || a.obj == nil || hwnd == 0 {
		return false
	}
	args := []uintptr{uintptr(unsafe.Pointer(a.obj)), hwnd, objidClient, 0}
	if goruntime.GOARCH == "arm64" { // as in set
		words := *(*[2]uintptr)(unsafe.Pointer(&propidLiveSetting))
		args = append(args, words[0], words[1])
	} else {
		args = append(args, uintptr(unsafe.Pointer(&propidLiveSetting)))
	}
	// A VARIANT is too big for registers on either: it goes by address.
	v := &accVariant{vt: vtI4, val: livePolite}
	args = append(args, uintptr(unsafe.Pointer(v)))
	r, _, _ := syscall.SyscallN(a.obj.vtbl[accSetHwndProp], args...)
	goruntime.KeepAlive(v)
	if r != 0 {
		return false
	}
	a.lives = append(a.lives, hwnd)
	return true
}

// announce has a screen reader say what a control now says, without moving
// the focus. What is not shown is not said. A variable, for tests.
var announce = func(hwnd uintptr) {
	if shown, _, _ := procIsWindowVisible.Call(hwnd); shown != 0 && windowText(hwnd) != "" {
		procNotifyWinEvent.Call(liveRegionChanged, hwnd, objidClient, 0)
	}
}

// release takes the names back. The controls must still be there.
func (a *accNames) release() {
	if a == nil {
		return
	}
	if a.obj != nil {
		for _, hwnd := range a.named {
			_, _, _ = syscall.SyscallN(a.obj.vtbl[accClearHwndProps], uintptr(unsafe.Pointer(a.obj)), hwnd, objidClient, 0,
				uintptr(unsafe.Pointer(&propidAccName)), 1)
		}
		for _, hwnd := range a.lives {
			_, _, _ = syscall.SyscallN(a.obj.vtbl[accClearHwndProps], uintptr(unsafe.Pointer(a.obj)), hwnd, objidClient, 0,
				uintptr(unsafe.Pointer(&propidLiveSetting)), 1)
		}
		_, _, _ = syscall.SyscallN(a.obj.vtbl[accRelease], uintptr(unsafe.Pointer(a.obj)))
		a.obj, a.named, a.lives = nil, nil, nil
	}
	if a.com {
		windows.CoUninitialize()
		a.com = false
	}
}
