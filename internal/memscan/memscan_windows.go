package memscan

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procVirtualQueryEx = windows.NewLazySystemDLL("kernel32.dll").NewProc("VirtualQueryEx")
)

// regions calls f for each committed, readable region of process pid.
func regions(pid int, f func(read func(uint64, []byte) (int, error), start, size uint64)) error {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("memscan: open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(h)
	read := func(addr uint64, buf []byte) (int, error) {
		var n uintptr
		err := windows.ReadProcessMemory(h, uintptr(addr), &buf[0], uintptr(len(buf)), &n)
		if n > 0 {
			return int(n), nil
		}
		return 0, err
	}
	var addr uintptr
	for {
		var mbi windows.MemoryBasicInformation
		r, _, _ := procVirtualQueryEx.Call(uintptr(h), addr, uintptr(unsafe.Pointer(&mbi)), unsafe.Sizeof(mbi))
		if r == 0 {
			return nil
		}
		if mbi.State == windows.MEM_COMMIT && readable(mbi.Protect) {
			f(read, uint64(mbi.BaseAddress), uint64(mbi.RegionSize))
		}
		next := mbi.BaseAddress + mbi.RegionSize
		if next <= addr {
			return nil
		}
		addr = next
	}
}

func readable(protect uint32) bool {
	if protect&(windows.PAGE_GUARD|windows.PAGE_NOACCESS) != 0 {
		return false
	}
	return protect&(windows.PAGE_READONLY|windows.PAGE_READWRITE|windows.PAGE_WRITECOPY|
		windows.PAGE_EXECUTE_READ|windows.PAGE_EXECUTE_READWRITE|windows.PAGE_EXECUTE_WRITECOPY) != 0
}
