package winhello

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"
)

// Nothing here prompts: that takes a user, so it is checked by hand.

func TestBuffers(t *testing.T) {
	want := []byte("in and out of the Windows Runtime")
	err := onThread(func() error {
		buf, err := newBuffer(want)
		if err != nil {
			return err
		}
		defer buf.release()
		got, err := bufferBytes(buf)
		if err == nil && !bytes.Equal(got, want) {
			err = fmt.Errorf("got %q", got)
		}
		return err
	})
	if err != nil {
		t.Error(err)
	}
}

func TestKeyThatIsNotThere(t *testing.T) {
	err := KeyAvailable()
	t.Logf("Windows Hello keys: %v", err)
	if err != nil {
		if !errors.Is(err, ErrUnavailable) {
			t.Error(err)
		}
		return
	}
	const name = "sshush-test-no-such-key"
	if _, err := Sign(name, []byte("x")); !errors.Is(err, ErrNoKey) {
		t.Errorf("sign: %v, want %v", err, ErrNoKey)
	}
	if err := DeleteKey(name); err != nil {
		t.Errorf("delete: %v", err)
	}
}

func TestCheckSignature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	challenge := []byte("challenge")
	sum := sha256.Sum256(challenge)
	sig, _ := rsa.SignPKCS1v15(nil, key, crypto.SHA256, sum[:])
	if err := checkSignature(spki, challenge, sig); err != nil {
		t.Error(err)
	}
	// One with randomness in it would unlock nothing the next time.
	pss, _ := rsa.SignPSS(rand.Reader, key, crypto.SHA256, sum[:], nil)
	if checkSignature(spki, challenge, pss) == nil {
		t.Error("took a PSS signature")
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecSPKI, _ := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if checkSignature(ecSPKI, challenge, sig) == nil {
		t.Error("took an ECDSA key")
	}
}

func TestTPMRoundTrip(t *testing.T) {
	if err := TPMAvailable(); err != nil {
		t.Skip(err)
	}
	var id [8]byte
	_, _ = rand.Read(id[:])
	name := fmt.Sprintf("sshush-test-%x", id)
	secret := bytes.Repeat([]byte{7}, 32)
	sealed, err := tpmSeal(name, secret, false)
	if err != nil {
		t.Skipf("the TPM makes no key here: %v", err)
	}
	defer func() { _ = TPMDelete(name) }()
	if got, err := TPMOpen(name, sealed); err != nil || !bytes.Equal(got, secret) {
		t.Errorf("opened %x, %v", got, err)
	}
	if err := TPMDelete(name); err != nil {
		t.Error(err)
	}
	if _, err := TPMOpen(name, sealed); !errors.Is(err, errNoTPMKey) {
		t.Errorf("open without the key: %v", err)
	}
	if err := TPMDelete(name); err != nil {
		t.Errorf("delete again: %v", err)
	}
}

func TestDPAPIRoundTrip(t *testing.T) {
	secret, entropy := []byte("a secret"), []byte("vault id")
	sealed, err := Protect(secret, entropy)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, secret) {
		t.Error("not encrypted")
	}
	if got, err := Unprotect(sealed, entropy); err != nil || !bytes.Equal(got, secret) {
		t.Errorf("got %q, %v", got, err)
	}
	if _, err := Unprotect(sealed, []byte("another")); err == nil {
		t.Error("opened for another vault")
	}
	if _, err := Unprotect(nil, entropy); err == nil {
		t.Error("opened nothing")
	}
}
