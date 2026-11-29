package knownhosts

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestNameIn(t *testing.T) {
	key := func() ssh.PublicKey {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		k, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	a, b, c, ca := key(), key(), key(), key()
	data := []byte("# a comment\n\nnot a line\n" +
		"@cert-authority *.example.com " + string(ssh.MarshalAuthorizedKey(ca)) +
		knownhosts.HashHostname("secret.example.com") + " " + string(ssh.MarshalAuthorizedKey(b)) +
		"github.com,192.0.2.1 " + string(ssh.MarshalAuthorizedKey(a)) +
		"[host.example.com]:2222 " + string(ssh.MarshalAuthorizedKey(c)))
	for _, tc := range []struct {
		key  ssh.PublicKey
		want string
	}{{a, "github.com"}, {b, ""}, {c, "host.example.com:2222"}, {ca, ""}, {key(), ""}} {
		if got := nameIn(data, tc.key); got != tc.want {
			t.Errorf("name = %q, want %q", got, tc.want)
		}
	}
}
