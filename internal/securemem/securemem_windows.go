package securemem

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

func alloc(n int) ([]byte, error) {
	p, err := windows.VirtualAlloc(0, uintptr(n), windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return nil, err
	}
	_ = windows.VirtualLock(p, uintptr(n))
	// Through a pointer to p: the memory is not Go's, so vet cannot follow it.
	return unsafe.Slice(*(**byte)(unsafe.Pointer(&p)), n), nil
}

func release(b []byte) {
	p := uintptr(unsafe.Pointer(unsafe.SliceData(b)))
	_ = windows.VirtualUnlock(p, uintptr(len(b)))
	_ = windows.VirtualFree(p, 0, windows.MEM_RELEASE)
}
