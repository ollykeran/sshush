package securemem

import "sync"

// Sealed keeps a secret, such as the vault's master key, so that it cannot be
// read from this process's memory between uses: on Windows encrypted with
// CryptProtectMemory, whose key is the system's and never in the process; on
// Linux in the kernel keyring, as a key only one thread of this process
// possesses. Elsewhere
// (or where those fail) it is in memory from [New], which is the best there is.
//
// A Sealed is safe for concurrent use. Open may be called at once from many
// goroutines; Destroy waits for them.
type Sealed struct {
	mu sync.RWMutex
	s  sealer // nil once destroyed
	n  int
}

type sealer interface {
	// open puts the secret into buf, which is len(secret) long.
	open(buf []byte) error
	destroy()
}

// Seal keeps b, zeroing it (and freeing it, if it is from [New]). An empty b
// is refused.
func Seal(b []byte) (*Sealed, error) {
	if len(b) == 0 {
		return nil, errEmpty
	}
	defer Free(b)
	s, err := seal(b)
	if err != nil {
		s = plain(b)
	}
	return &Sealed{s: s, n: len(b)}, nil
}

// Len is the secret's length.
func (s *Sealed) Len() int { return s.n }

// Open calls f with the secret, in memory from [New] that is zeroed and freed
// when f returns: f must not keep it. It fails once s is destroyed.
func (s *Sealed) Open(f func(secret []byte) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.s == nil {
		return errDestroyed
	}
	buf := New(s.n)
	defer Free(buf)
	if err := s.s.open(buf); err != nil {
		return err
	}
	return f(buf)
}

// Destroy forgets the secret. A nil s, or one destroyed already, is fine.
func (s *Sealed) Destroy() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.s != nil {
		s.s.destroy()
		s.s = nil
	}
}

type sealError string

func (e sealError) Error() string { return string(e) }

const (
	errEmpty     = sealError("securemem: nothing to seal")
	errDestroyed = sealError("securemem: sealed secret destroyed")
)

// plainSealer is the fallback: the secret in memory from New.
type plainSealer struct{ b []byte }

// plain copies b, which stays the caller's to free: Seal frees it.
func plain(b []byte) sealer {
	own := New(len(b))
	copy(own, b)
	return &plainSealer{own}
}

func (p *plainSealer) open(buf []byte) error { copy(buf, p.b); return nil }
func (p *plainSealer) destroy()              { Free(p.b) }
