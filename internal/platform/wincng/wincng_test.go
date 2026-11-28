package wincng

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"math/big"
	"testing"

	ssh "golang.org/x/crypto/ssh"
)

// pinnedEd25519Blob is a decrypted store value as the Windows agent writes
// it for ssh-add of an Ed25519 key: string "ssh-ed25519", string public key
// (32 bytes), string private key (seed then public, 64 bytes). The seed is
// 0x01..0x20.
const (
	pinnedEd25519Blob = "0000000b7373682d656432353531390000002079b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664000000400102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2079b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"
	pinnedEd25519FP   = "SHA256:eVkCKHnc5RjanBduU2vmOecbFl3M9wOgHdk24INJytY"
)

func TestParsePrivateBlob_pinnedEd25519(t *testing.T) {
	blob, _ := hex.DecodeString(pinnedEd25519Blob)
	priv, err := ParsePrivateBlob(blob)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if got := ssh.FingerprintSHA256(s.PublicKey()); got != pinnedEd25519FP {
		t.Fatalf("fingerprint = %s, want %s", got, pinnedEd25519FP)
	}
	// A trailing comment, as in the add-identity request, is ignored.
	if _, err := ParsePrivateBlob(append(blob, ssh.Marshal(struct{ C string }{"c"})...)); err != nil {
		t.Fatalf("with comment: %v", err)
	}
}

// agentBlob lays out a key the way OpenSSH's sshkey_private_serialize does.
func agentBlob(t *testing.T, key any) []byte {
	t.Helper()
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return ssh.Marshal(struct {
			T                   string
			N, E, D, Iqmp, P, Q *big.Int
		}{ssh.KeyAlgoRSA, k.N, big.NewInt(int64(k.E)), k.D, k.Precomputed.Qinv, k.Primes[0], k.Primes[1]})
	case *ecdsa.PrivateKey:
		pub, _ := ssh.NewPublicKey(&k.PublicKey)
		var parts struct {
			T, Curve string
			Q        []byte
		}
		_ = ssh.Unmarshal(pub.Marshal(), &parts)
		return ssh.Marshal(struct {
			T, Curve string
			Q        []byte
			D        *big.Int
		}{parts.T, parts.Curve, parts.Q, k.D})
	}
	t.Fatalf("unexpected %T", key)
	return nil
}

func TestParsePrivateBlob_rsaAndECDSA(t *testing.T) {
	r, _ := rsa.GenerateKey(rand.Reader, 2048)
	e, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	for _, key := range []any{r, e} {
		got, err := ParsePrivateBlob(agentBlob(t, key))
		if err != nil {
			t.Fatalf("%T: %v", key, err)
		}
		want, _ := ssh.NewSignerFromKey(key)
		if err := checkMatches(got, want.PublicKey()); err != nil {
			t.Fatalf("%T: %v", key, err)
		}
	}
}

func TestParsePrivateBlob_rejects(t *testing.T) {
	for _, typ := range []string{ssh.KeyAlgoDSA, "ssh-ed25519-cert-v01@openssh.com", "sk-ssh-ed25519@openssh.com"} {
		if _, err := ParsePrivateBlob(ssh.Marshal(struct{ T string }{typ})); err == nil {
			t.Errorf("%s accepted", typ)
		}
	}
}
