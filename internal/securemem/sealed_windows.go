package securemem

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	crypt32                  = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtectMemory   = crypt32.NewProc("CryptProtectMemory")
	procCryptUnprotectMemory = crypt32.NewProc("CryptUnprotectMemory")
)

const (
	protectBlock       = 16 // CRYPTPROTECTMEMORY_BLOCK_SIZE
	protectSameProcess = 0  // CRYPTPROTECTMEMORY_SAME_PROCESS
)

func sealing() string { return SealCryptProtect }

// protectedSealer keeps the secret encrypted by CryptProtectMemory for this
// process: only a call from inside it can decrypt it.
type protectedSealer struct{ b []byte } // padded to protectBlock

func seal(secret []byte) (sealer, error) {
	n := (len(secret) + protectBlock - 1) / protectBlock * protectBlock
	b := New(n)
	copy(b, secret)
	if err := cryptMemory(procCryptProtectMemory, b); err != nil {
		Free(b)
		return nil, err
	}
	return &protectedSealer{b}, nil
}

func (p *protectedSealer) open(buf []byte) error {
	tmp := New(len(p.b))
	defer Free(tmp)
	copy(tmp, p.b)
	if err := cryptMemory(procCryptUnprotectMemory, tmp); err != nil {
		return err
	}
	copy(buf, tmp)
	return nil
}

func (p *protectedSealer) destroy() { Free(p.b) }

func cryptMemory(proc *windows.LazyProc, b []byte) (err error) {
	Native(func() {
		if r, _, e := proc.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), protectSameProcess); r == 0 {
			err = fmt.Errorf("securemem: %s: %w", proc.Name, e)
		}
	})
	return err
}
