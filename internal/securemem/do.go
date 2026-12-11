package securemem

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
