package securemem

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// keyringFailed is set once the kernel keyring has refused a key (a seccomp
// filter, a container without it, the quota), so Status says so.
var keyringFailed atomic.Bool

func sealing() string {
	if keyringFailed.Load() {
		return SealNone
	}
	return SealKeyring
}

// Possessor-only permissions: view, read, search (which invalidating needs)
// and set attributes. Not even other processes of the user may read it.
const keyPerm = 0x01000000 | 0x02000000 | 0x08000000 | 0x20000000

// keyringSealer keeps the secret as a "user" key in the thread keyring of
// the keyring thread: in kernel memory, and possessed by that thread alone.
type keyringSealer struct{ id int }

// Keyring calls run on one OS thread. A thread keyring is that thread's, and
// even the process keyring is installed in the credentials of the thread that
// makes it, not in those of threads that exist already: Go moves goroutines
// between threads, so a key added on one could not be read on another.
var (
	keyringCalls = make(chan func())
	startKeyring sync.Once
)

func onKeyringThread(f func()) {
	startKeyring.Do(func() {
		go func() {
			runtime.LockOSThread() // for good: the thread ends with the process
			for f := range keyringCalls {
				f()
			}
		}()
	})
	done := make(chan struct{})
	keyringCalls <- func() { f(); close(done) }
	<-done
}

func seal(secret []byte) (s sealer, err error) {
	var name [8]byte
	_, _ = rand.Read(name[:])
	onKeyringThread(func() {
		var id int
		id, err = unix.AddKey("user", "sshush:"+hex.EncodeToString(name[:]), secret, unix.KEY_SPEC_THREAD_KEYRING)
		if err != nil {
			err = fmt.Errorf("securemem: add key: %w", err)
			return
		}
		if err = unix.KeyctlSetperm(id, keyPerm); err != nil {
			_, _ = unix.KeyctlInt(unix.KEYCTL_INVALIDATE, id, 0, 0, 0)
			err = fmt.Errorf("securemem: key permissions: %w", err)
			return
		}
		s = &keyringSealer{id}
	})
	if err != nil {
		keyringFailed.Store(true)
	}
	return s, err
}

func (k *keyringSealer) open(buf []byte) (err error) {
	onKeyringThread(func() {
		var n int
		n, err = unix.KeyctlBuffer(unix.KEYCTL_READ, k.id, buf, 0)
		switch {
		case err != nil:
			err = fmt.Errorf("securemem: read key: %w", err)
		case n != len(buf):
			err = fmt.Errorf("securemem: read key: %d bytes, want %d", n, len(buf))
		}
	})
	return err
}

func (k *keyringSealer) destroy() {
	onKeyringThread(func() { _, _ = unix.KeyctlInt(unix.KEYCTL_INVALIDATE, k.id, 0, 0, 0) })
}
