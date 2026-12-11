// Package securemem keeps small secrets in memory that is off Go's heap, so
// that the garbage collector leaves no copies of it, and locked, so that it is
// not paged out to disk.
//
// It covers the bytes that are put in it and no more: what the crypto packages
// derive from them, such as an expanded AES key or a parsed private key, is on
// the heap like anything else. For those: [Do] runs the work so what it leaves
// on the stack (and, with the Go runtime's help, the heap) is erased, [Wipe]
// and [WipeKey] clear what it made, and [Sealed] keeps a secret unreadable
// between uses.
package securemem

import (
	"sync"
	"unsafe"
)

var (
	mu     sync.Mutex
	blocks = map[*byte][]byte{} // by first byte, each block whole
)

// New returns n zero bytes, for [Free] to release. Where the system will not
// lock them they are unlocked, and where it gives none they are on the heap: a
// secret that could be paged out beats an agent that cannot unlock.
func New(n int) []byte {
	if n <= 0 {
		return nil
	}
	block, err := alloc(n)
	if err != nil || len(block) < n {
		noteAlloc(BackendHeap, false)
		return make([]byte, n)
	}
	mu.Lock()
	defer mu.Unlock()
	blocks[unsafe.SliceData(block)] = block
	return block[:n:n]
}

// Move returns b in memory from [New]: b itself if it is already there,
// otherwise a copy, and b is zeroed.
func Move(b []byte) []byte {
	if owned(b) {
		return b
	}
	out := New(len(b))
	copy(out, b)
	clear(b)
	return out
}

// owned is whether b starts a block from New.
func owned(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	mu.Lock()
	defer mu.Unlock()
	_, ok := blocks[unsafe.SliceData(b)]
	return ok
}

// Free zeroes b, and gives its memory back if it came from [New]. Nothing may
// use b afterwards: touching memory given back ends the process. A slice of
// any other origin is only zeroed.
func Free(b []byte) {
	if len(b) == 0 {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	p := unsafe.SliceData(b)
	if block, ok := blocks[p]; ok {
		clear(block) // whole: b may be shorter than what was asked for
		delete(blocks, p)
		release(block)
		return
	}
	clear(b)
}
