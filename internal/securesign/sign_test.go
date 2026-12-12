package securesign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"testing"

	ssh "golang.org/x/crypto/ssh"
)

// TestSign signs with every kind of key and algorithm, and checks the
// signatures (Sign checks them as well) and that Ed25519's are Go's.
func TestSign(t *testing.T) {
	data := []byte("data to sign")
	for name, k := range testKeys(t) {
		pub, err := ssh.NewPublicKey(k.Public())
		if err != nil {
			t.Fatal(err)
		}
		var encoded []byte
		if ed, ok := k.(ed25519.PrivateKey); ok {
			encoded = ed.Seed()
		} else if encoded, err = x509.MarshalPKCS8PrivateKey(k); err != nil {
			t.Fatal(err)
		}
		algs := []string{""}
		if pub.Type() == ssh.KeyAlgoRSA {
			algs = append(algs, ssh.KeyAlgoRSA, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512)
		}
		for _, alg := range algs {
			sig, err := Sign(pub, encoded, data, alg)
			if err != nil {
				t.Fatalf("%s %q: %v", name, alg, err)
			}
			if err := pub.Verify(data, sig); err != nil {
				t.Errorf("%s %q: %v", name, alg, err)
			}
			want := alg
			if want == "" {
				want = pub.Type()
			}
			if sig.Format != want {
				t.Errorf("%s: format %q, want %q", name, sig.Format, want)
			}
			if ed, ok := k.(ed25519.PrivateKey); ok && !bytes.Equal(sig.Blob, ed25519.Sign(ed, data)) {
				t.Errorf("ed25519 signature differs from crypto/ed25519's")
			}
		}
		if _, err := Sign(pub, encoded, data, "nonsense"); err == nil {
			t.Errorf("%s: signed with an algorithm that is not its", name)
		}
	}
}

// TestSignGo checks the path other systems take, on this one too.
func TestSignGo(t *testing.T) {
	for name, k := range testKeys(t) {
		if name == "ed25519" {
			continue
		}
		pub, _ := ssh.NewPublicKey(k.Public())
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		format, hash, err := signatureAlgorithm(pub, "")
		if err != nil {
			t.Fatal(err)
		}
		data := []byte("go")
		blob, err := signGo(pub.Type(), der, digest(hash, data), hash)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := pub.Verify(data, &ssh.Signature{Format: format, Blob: blob}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
