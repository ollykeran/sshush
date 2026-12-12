package securesign

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"

	"github.com/ollykeran/sshush/internal/securemem"
	ssh "golang.org/x/crypto/ssh"
)

func testKeys(t *testing.T) map[string]crypto.Signer {
	t.Helper()
	keys := map[string]crypto.Signer{}
	for _, bits := range []int{1024, 2048, 3072} {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		keys["rsa"+big.NewInt(int64(bits)).String()] = k
	}
	for name, c := range map[string]elliptic.Curve{"p256": elliptic.P256(), "p384": elliptic.P384(), "p521": elliptic.P521()} {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[name] = k
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys["ed25519"] = ed
	return keys
}

// TestMarshalKeyMatchesX509 checks MarshalKey writes what x509 does.
func TestMarshalKeyMatchesX509(t *testing.T) {
	for name, k := range testKeys(t) {
		if name == "ed25519" {
			continue
		}
		want, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		got, err := MarshalKey(k)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: MarshalKey differs from x509\ngot  %x\nwant %x", name, got, want)
		}
		securemem.Free(got)
	}
}

// TestReadPEM reads keys as x/crypto writes them, and checks what it keeps is
// what the vault kept before: the seed, or x509's PKCS#8.
func TestReadPEM(t *testing.T) {
	for name, k := range testKeys(t) {
		block, err := ssh.MarshalPrivateKey(k, "a comment "+name)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ReadPEM(pem.EncodeToMemory(block))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var want []byte
		if ed, ok := k.(ed25519.PrivateKey); ok {
			want = ed.Seed()
		} else if want, err = x509.MarshalPKCS8PrivateKey(k); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Encoded, want) {
			t.Errorf("%s: kept %x, want %x", name, got.Encoded, want)
		}
		wantPub, _ := ssh.NewPublicKey(k.Public())
		if !bytes.Equal(got.Public.Marshal(), wantPub.Marshal()) || got.Comment != "a comment "+name {
			t.Errorf("%s: public key or comment wrong: %q", name, got.Comment)
		}
		securemem.Free(got.Encoded)
	}
}

func TestReadPEMNotHandled(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	encrypted, err := ssh.MarshalPrivateKeyWithPassphrase(k, "", []byte("pass"))
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	for name, data := range map[string][]byte{
		"encrypted": pem.EncodeToMemory(encrypted),
		"pkcs8":     pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		"junk":      []byte("hello"),
	} {
		if _, err := ReadPEM(data); err != ErrNotHandled {
			t.Errorf("%s: got %v, want ErrNotHandled", name, err)
		}
	}
}

// TestReadPEMMismatch refuses a file whose private key is not its public key's.
func TestReadPEMMismatch(t *testing.T) {
	a, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ba, _ := ssh.MarshalPrivateKey(a, "")
	bb, _ := ssh.MarshalPrivateKey(b, "")
	// Put b's public key at the front of a's file.
	pa, _ := ssh.NewPublicKey(&a.PublicKey)
	pb, _ := ssh.NewPublicKey(&b.PublicKey)
	ba.Bytes = bytes.Replace(ba.Bytes, pa.Marshal(), pb.Marshal(), 1)
	_ = bb
	if _, err := ReadPEM(pem.EncodeToMemory(ba)); err == nil || err == ErrNotHandled {
		t.Errorf("mismatched key: got %v", err)
	}
}

func TestDModPrimeMinusOne(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	for _, p := range k.Primes {
		got, err := dModPrimeMinusOne(k.D.Bytes(), p.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		want := new(big.Int).Mod(k.D, new(big.Int).Sub(p, big.NewInt(1)))
		if new(big.Int).SetBytes(got).Cmp(want) != 0 {
			t.Errorf("got %x, want %x", got, want)
		}
	}
}

func TestCheckQinv(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	p, q := k.Primes[0].Bytes(), k.Primes[1].Bytes()
	if !checkQinv(p, q, k.Precomputed.Qinv.Bytes()) {
		t.Fatal("right Qinv refused")
	}
	wrong := new(big.Int).Add(k.Precomputed.Qinv, big.NewInt(1))
	if checkQinv(p, q, wrong.Bytes()) {
		t.Fatal("wrong Qinv accepted")
	}
	// q^-1 mod p is not p^-1 mod q.
	if checkQinv(q, p, k.Precomputed.Qinv.Bytes()) {
		t.Fatal("Qinv of the primes the other way round accepted")
	}
}

func TestModOf(t *testing.T) {
	for range 20 {
		x, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 3072))
		m, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 1536))
		m.Add(m, big.NewInt(1))
		got := new(big.Int).SetBytes(modOf(x.Bytes(), m.Bytes()))
		if want := new(big.Int).Mod(x, m); got.Cmp(want) != 0 {
			t.Fatalf("%x mod %x: got %x, want %x", x, m, got, want)
		}
		a := new(big.Int).Mod(x, m)
		got = new(big.Int).SetBytes(mulMod(a.FillBytes(make([]byte, len(m.Bytes()))), x.Bytes(), m.Bytes()))
		if want := new(big.Int).Mod(new(big.Int).Mul(a, x), m); got.Cmp(want) != 0 {
			t.Fatalf("mulMod: got %x, want %x", got, want)
		}
	}
}
