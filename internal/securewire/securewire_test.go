package securewire

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/ollykeran/sshush/internal/securemem"
	"golang.org/x/crypto/ssh"
)

// TestBuildMatchesSSHMarshal: what Build writes is what ssh.Marshal writes
// for the same fields, mpints of every awkward length included.
func TestBuildMatchesSSHMarshal(t *testing.T) {
	ints := []*big.Int{
		big.NewInt(0), big.NewInt(1), big.NewInt(0x7f), big.NewInt(0x80), big.NewInt(0xff),
		big.NewInt(0x100), big.NewInt(0x8000), new(big.Int).Lsh(big.NewInt(1), 255),
		new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1)),
	}
	for _, n := range ints {
		type msg struct {
			Type    byte
			Count   uint32
			Name    string
			Secret  []byte
			N       *big.Int
			Comment string
			Rest    []byte `ssh:"rest"`
		}
		want := ssh.Marshal(msg{17, 3, "ssh-rsa", []byte("s3cret"), n, "me", []byte{2}})
		got := Build(Byte(17), Uint32(3), Text("ssh-rsa"), String([]byte("s3cret")), MPInt(n), Text("me"), Raw([]byte{2}))
		if !bytes.Equal(got, want) {
			t.Errorf("mpint %x:\n got %x\nwant %x", n, got, want)
		}
		securemem.Free(got)
	}
}

func TestFrameAndNested(t *testing.T) {
	got := Frame(Byte(27), Text("op"), Nested(Byte(1), Byte(2), Raw([]byte("xy"))))
	defer securemem.Free(got)
	want := []byte{0, 0, 0, 15, 27, 0, 0, 0, 2, 'o', 'p', 0, 0, 0, 4, 1, 2, 'x', 'y'}
	if !bytes.Equal(got, want) {
		t.Errorf("got %x, want %x", got, want)
	}
}
