package securemem

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Calls into Windows run on the thread's own stack, which Go does not clear
// as it does a goroutine's (Do): CNG leaves pieces of a key it imported in
// its stack frames there, and they stay until something writes over them.

var procRtlCaptureContext = windows.NewLazySystemDLL("ntdll.dll").NewProc("RtlCaptureContext")

// Native runs f, which calls into Windows with secrets, on one thread, then
// zeroes what those calls left on that thread's stack.
func Native(f func()) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	f()
	wipeThreadStack()
}

// wipeThreadStack zeroes the committed part of this thread's stack below the
// frames in use. The stack pointer of a call into Windows, made from here, is
// as deep as Go's own frames on that stack go: what is below it is what the
// calls before left.
func wipeThreadStack() {
	if contextSPOffset == 0 || procRtlCaptureContext.Find() != nil {
		return
	}
	// CONTEXT must be 16-byte aligned.
	buf := make([]byte, contextSize+16)
	ctx := buf[(16-uintptr(unsafe.Pointer(&buf[0]))%16)%16:][:contextSize]
	procRtlCaptureContext.Call(uintptr(unsafe.Pointer(&ctx[0])))
	sp := *(*uintptr)(unsafe.Pointer(&ctx[contextSPOffset]))
	clear(buf)
	base := committedBelow(sp)
	// The capture's own frame is gone, but leave a little room below sp all
	// the same: nothing of a key is that close to Go's frames.
	end := (sp - 256) &^ 15
	if base == 0 || end <= base {
		return
	}
	clear(unsafe.Slice(*(**byte)(unsafe.Pointer(&base)), end-base))
}

// committedBelow is where the committed, writable pages around sp begin, or
// 0. A stack is one reservation: uncommitted at the bottom, then a guard page,
// then what is committed up to the top. VirtualQuery describes the pages from
// the one it is given upwards, so the walk starts at the bottom.
func committedBelow(sp uintptr) uintptr {
	var mbi windows.MemoryBasicInformation
	if windows.VirtualQuery(sp, &mbi, unsafe.Sizeof(mbi)) != nil {
		return 0
	}
	for addr := mbi.AllocationBase; addr <= sp; addr = mbi.BaseAddress + mbi.RegionSize {
		if windows.VirtualQuery(addr, &mbi, unsafe.Sizeof(mbi)) != nil || mbi.RegionSize == 0 {
			return 0
		}
		if sp < mbi.BaseAddress+mbi.RegionSize {
			if mbi.State != windows.MEM_COMMIT || mbi.Protect != windows.PAGE_READWRITE {
				return 0
			}
			return mbi.BaseAddress
		}
	}
	return 0
}
