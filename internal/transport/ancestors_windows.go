package transport

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// parentLookup returns a function that gives a process's parent, or 0, as of
// now. Windows keeps only the number a parent had, which may since have been
// given to another process: one younger than its child is not its parent.
func parentLookup() func(uint32) uint32 {
	parents := map[uint32]uint32{}
	if snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0); err == nil {
		defer windows.CloseHandle(snap)
		e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
		for err := windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
			parents[e.ProcessID] = e.ParentProcessID
		}
	}
	return func(pid uint32) uint32 {
		parent := parents[pid]
		if parent == 0 {
			return 0
		}
		born, parentBorn := createdAt(pid), createdAt(parent)
		if born == 0 || parentBorn == 0 || parentBorn > born {
			return 0
		}
		return parent
	}
}

// createdAt is when the process pid started, or 0 if that is not known.
func createdAt(pid uint32) int64 {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(h)
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exited, &kernel, &user) != nil {
		return 0
	}
	return created.Nanoseconds()
}
