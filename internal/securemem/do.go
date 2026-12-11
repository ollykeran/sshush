package securemem

import (
	"runtime"
	"runtime/debug"
	"time"
)

// Do runs f, which handles secrets, so that what it leaves behind is erased.
// Where the Go runtime can (runtime/secret: linux/amd64 and linux/arm64,
// built with GOEXPERIMENT=runtimesecret) it erases f's registers and stack
// when f returns, and the heap memory f allocated once the garbage collector
// finds it unreachable. Elsewhere f runs on a goroutine of this package whose
// stack never moves and is zeroed after f: heap memory f allocated is left to
// [Wipe] and [WipeKey].
//
// f should copy what it returns into memory its caller allocated. Do returns
// once f has, and re-panics with f's panic.
func Do(f func()) { do(f) }

// Purge has the garbage collector run and the memory it frees given back to
// the system, which discards its contents: what work on secrets left in freed
// heap memory is gone with it. With runtime/secret it is also what has the
// runtime erase what [Do]'s work allocated. Memory still partly in use stays,
// so it is a sweep after the fact, not a guarantee. Call it when a lot is
// done with, such as on lock; it returns at once and does the work behind.
//
// Two collections: some of what crypto keeps of a key (crypto/ecdsa's cache
// of keys made ready to sign with) goes only after a cleanup that the first
// one's collecting the key starts.
func Purge() {
	go func() {
		runtime.GC()
		time.Sleep(50 * time.Millisecond) // for cleanups to run
		debug.FreeOSMemory()              // a GC, then the release
	}()
}
