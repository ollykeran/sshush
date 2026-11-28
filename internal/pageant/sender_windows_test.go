package pageant

import (
	"fmt"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A window of this test's own stands in for the Pageant window, so that this
// runs whether or not some program answers as Pageant.
func TestWatchSenders(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	class, _ := windows.UTF16PtrFromString("STATIC")
	hwnd, _, err := user32.NewProc("CreateWindowExW").Call(0, uintptr(unsafe.Pointer(class)), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	if hwnd == 0 {
		t.Fatal(err)
	}
	defer user32.NewProc("DestroyWindow").Call(hwnd)
	watchSenders(hwnd)

	me := windows.GetCurrentProcessId()
	send := func(sender uintptr, name string) uint32 {
		b := append([]byte(name), 0)
		cd := copyData{size: uint32(len(b)), data: &b[0]}
		senderPID = 1
		user32.NewProc("SendMessageW").Call(hwnd, wmCopyData, sender, uintptr(unsafe.Pointer(&cd)))
		runtime.KeepAlive(b)
		return senderPID
	}
	if pid := send(hwnd, "anything"); pid != me {
		t.Errorf("with its window: %d, want %d", pid, me)
	}
	// As PuTTY, WinSCP and the rest send it.
	if pid := send(0, fmt.Sprintf("PageantRequest%08x", windows.GetCurrentThreadId())); pid != me {
		t.Errorf("by its thread: %d, want %d", pid, me)
	}
	for _, name := range []string{"", "PageantRequest", "PageantRequestzz", "PageantRequestfffffffff", "other1234"} {
		if pid := send(0, name); pid != 0 {
			t.Errorf("%q: %d, want nobody", name, pid)
		}
	}
}
