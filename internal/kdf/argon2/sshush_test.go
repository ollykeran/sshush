package argon2

import (
	"bytes"
	"crypto/rand"
	"testing"

	upstream "golang.org/x/crypto/argon2"
)

// TestSameAsUpstream checks the changes changed nothing derived.
func TestSameAsUpstream(t *testing.T) {
	for _, threads := range []uint8{1, 3} {
		pass := make([]byte, 20)
		salt := make([]byte, 16)
		rand.Read(pass)
		rand.Read(salt)
		got := IDKey(pass, salt, 2, 256, threads, 32)
		want := upstream.IDKey(pass, salt, 2, 256, threads, 32)
		if !bytes.Equal(got, want) {
			t.Errorf("threads %d: IDKey differs from x/crypto", threads)
		}
		if got, want := Key(pass, salt, 2, 256, threads, 80), upstream.Key(pass, salt, 2, 256, threads, 80); !bytes.Equal(got, want) {
			t.Errorf("threads %d: Key differs from x/crypto", threads)
		}
	}
}
