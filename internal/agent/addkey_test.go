package agent

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"net"
	"testing"
	"time"

	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// serveKeys serves a keys-mode agent with no keys on one end of a pipe, and
// returns a client on the other.
func serveKeys(t *testing.T) (sshagent.ExtendedAgent, *KDFLockedKeyring) {
	t.Helper()
	keys := NewKeysAgent(nil, "", nil)
	server, client := net.Pipe()
	go ServeClient(keys, server, Client{Via: ViaPipe}, nil)
	t.Cleanup(func() { client.Close() })
	return sshagent.NewClient(client), keys
}

// TestAddSecretly adds every kind of key, and a certificate for each, over
// the protocol, and signs with them: the requests are parsed by addkey.go,
// and the keys kept sealed.
func TestAddSecretly(t *testing.T) {
	c, _ := serveKeys(t)
	_, ca := testSigner(t)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	r, _ := rsa.GenerateKey(rand.Reader, 2048)
	e256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	e384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	e521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	data := []byte("signed")
	for _, k := range []crypto.Signer{ed, r, e256, e384, e521} {
		pub, err := ssh.NewPublicKey(k.Public())
		if err != nil {
			t.Fatal(err)
		}
		cert := testCert(t, ca, pub, time.Hour)
		for _, added := range []sshagent.AddedKey{
			{PrivateKey: k, Comment: "plain"},
			{PrivateKey: k, Comment: "with a certificate", Certificate: cert},
		} {
			if err := c.Add(added); err != nil {
				t.Fatalf("%s: add: %v", pub.Type(), err)
			}
		}
		for _, signAs := range []ssh.PublicKey{pub, cert} {
			flags := []sshagent.SignatureFlags{0}
			if pub.Type() == ssh.KeyAlgoRSA {
				flags = append(flags, sshagent.SignatureFlagRsaSha256, sshagent.SignatureFlagRsaSha512)
			}
			for _, f := range flags {
				sig, err := c.SignWithFlags(signAs, data, f)
				if err != nil {
					t.Fatalf("%s: sign (flags %d): %v", signAs.Type(), f, err)
				}
				if err := pub.Verify(data, sig); err != nil {
					t.Errorf("%s: verify (flags %d): %v", signAs.Type(), f, err)
				}
			}
		}
	}
	list, err := c.List()
	if err != nil || len(list) != 10 {
		t.Fatalf("list: %d keys, %v; want 10", len(list), err)
	}
	// Locking and unlocking go through addkey.go as well.
	if err := c.Lock([]byte("lock pass")); err != nil {
		t.Fatalf("lock: %v", err)
	}
	if err := c.Unlock([]byte("wrong")); err == nil {
		t.Fatal("unlocked with the wrong passphrase")
	}
	if err := c.Unlock([]byte("lock pass")); err != nil {
		t.Fatalf("unlock: %v", err)
	}
	if err := c.RemoveAll(); err != nil {
		t.Fatalf("remove all: %v", err)
	}
}

// TestAddSecretlyBadQinv refuses an RSA key whose CRT coefficient is wrong,
// rather than keeping one that cannot sign.
func TestAddSecretlyBadQinv(t *testing.T) {
	_, keys := serveKeys(t)
	r, _ := rsa.GenerateKey(rand.Reader, 2048)
	bad := rsaKey(r.N, bigE(r.E), r.D, r.Primes[0], r.Primes[1], r.Primes[0]) // not q⁻¹ mod p
	if err := keys.Add(sshagent.AddedKey{PrivateKey: bad}); err == nil {
		t.Fatal("added an RSA key with a wrong CRT coefficient")
	}
}

func bigE(e int) *big.Int { return big.NewInt(int64(e)) }
