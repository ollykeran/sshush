package securemem

import (
	"runtime"
	"testing"
	"unsafe"
)

// TestNativeWipesThreadStack checks that what calls into Windows leave on the
// thread's stack is zero after Native, down to the stack's committed end.
func TestNativeWipesThreadStack(t *testing.T) {
	if contextSPOffset == 0 {
		t.Skip("no CONTEXT layout for this architecture")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	b := New(64)
	defer Free(b)
	Native(func() {
		// Protecting memory runs CNG's AES on this thread's stack.
		for range 100 {
			if err := cryptMemory(procCryptProtectMemory, b); err != nil {
				t.Fatal(err)
			}
		}
	})
	buf := make([]byte, contextSize+16)
	ctx := buf[(16-uintptr(unsafe.Pointer(&buf[0]))%16)%16:][:contextSize]
	procRtlCaptureContext.Call(uintptr(unsafe.Pointer(&ctx[0])))
	sp := *(*uintptr)(unsafe.Pointer(&ctx[contextSPOffset]))
	base := committedBelow(sp)
	if base == 0 {
		t.Fatal("no committed stack found below sp")
	}
	// Below where Native wiped to, less what this test's own capture used.
	end := (sp-256)&^15 - 4096
	t.Logf("sp %#x, committed from %#x", sp, base)
	if end <= base {
		t.Fatalf("only %#x bytes of committed stack below sp", sp-base)
	}
	stack := unsafe.Slice(*(**byte)(unsafe.Pointer(&base)), end-base)
	for i, c := range stack {
		if c != 0 {
			t.Fatalf("byte %#x below the stack's committed end is %#x, after Native", i, c)
		}
	}
	t.Logf("%d bytes of the thread's stack are zero", len(stack))
}
