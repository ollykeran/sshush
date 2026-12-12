package securemem

import (
	"errors"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

func alloc(n int) ([]byte, error) {
	p, err := windows.VirtualAlloc(0, uintptr(n), windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return nil, err
	}
	err = windows.VirtualLock(p, uintptr(n))
	if errors.Is(err, windows.ERROR_WORKING_SET_QUOTA) && growWorkingSet(uintptr(n)) {
		err = windows.VirtualLock(p, uintptr(n))
	}
	noteAlloc(BackendLocked, err == nil)
	// Through a pointer to p: the memory is not Go's, so vet cannot follow it.
	return unsafe.Slice(*(**byte)(unsafe.Pointer(&p)), n), nil
}

var (
	procGetProcessWorkingSetSize = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessWorkingSetSize")
	growMu                       sync.Mutex
)

// growWorkingSet raises the process's minimum working set by n, as much as
// VirtualLock may lock: by default it locks only a few hundred kilobytes, and
// Argon2 asks for 64 MiB.
func growWorkingSet(n uintptr) bool {
	growMu.Lock()
	defer growMu.Unlock()
	self := windows.CurrentProcess()
	var lo, hi uintptr
	if r, _, _ := procGetProcessWorkingSetSize.Call(uintptr(self), uintptr(unsafe.Pointer(&lo)), uintptr(unsafe.Pointer(&hi))); r == 0 {
		return false
	}
	const slack = 1 << 20
	return windows.SetProcessWorkingSetSizeEx(self, lo+n+slack, max(hi, lo+n+slack), 0) == nil
}

func release(b []byte) {
	p := uintptr(unsafe.Pointer(unsafe.SliceData(b)))
	_ = windows.VirtualUnlock(p, uintptr(len(b)))
	_ = windows.VirtualFree(p, 0, windows.MEM_RELEASE)
}
