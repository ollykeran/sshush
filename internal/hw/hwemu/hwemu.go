// Package hwemu emulates the devices of package hw, for tests and for trying
// sshush out without them (builds with the hwemu tag). Nothing it holds is
// protected: it is never part of a release.
package hwemu

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ollykeran/sshush/internal/hw"
)

// Device is a security key, a TPM and a smartcard reader in one. With Dir set
// what it makes is in files there, so that processes can share it.
type Device struct {
	Dir string

	mu      sync.Mutex
	keys    map[string][]byte // PKCS #8, by name
	counter uint32

	// How the user, and the devices, behave.
	Untouched  bool          // the security key answers without a touch
	Unverified bool          // and without its PIN
	Delay      time.Duration // before it answers
	Err        error         // what it answers instead
	Verified   int           // how often Windows Hello was asked
	VerifyErr  error
	NoSHA512   bool // as some TPMs
	Cards      []hw.Card
}

// Providers is d as the devices of package hw.
func (d *Device) Providers() hw.Providers {
	return hw.Providers{FIDO: fido{d}, TPM: tpm{d}, Cards: cards{d}, Verify: func(string) error {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.Verified++
		return d.VerifyErr
	}}
}

func (d *Device) put(name string, key any) error {
	b, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.Dir != "" {
		return os.WriteFile(filepath.Join(d.Dir, name), b, 0o600)
	}
	if d.keys == nil {
		d.keys = map[string][]byte{}
	}
	d.keys[name] = b
	return nil
}

func (d *Device) get(name string) (crypto.Signer, error) {
	d.mu.Lock()
	b := d.keys[name]
	err, delay := d.Err, d.Delay
	d.mu.Unlock()
	time.Sleep(delay)
	if err != nil {
		return nil, err
	}
	if d.Dir != "" {
		b, _ = os.ReadFile(filepath.Join(d.Dir, name))
	}
	if b == nil {
		return nil, hw.ErrGone
	}
	key, err := x509.ParsePKCS8PrivateKey(b)
	if err != nil {
		return nil, err
	}
	return key.(crypto.Signer), nil
}

func (d *Device) generate(alg int) (key crypto.Signer, cose []byte, err error) {
	if alg == hw.AlgEdDSA {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, append([]byte{0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20}, pub...), err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pt, err := priv.PublicKey.Bytes()
	if err != nil {
		return nil, nil, err
	}
	cose = append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, pt[1:33]...)
	return priv, append(append(cose, 0x22, 0x58, 0x20), pt[33:]...), nil
}

type fido struct{ d *Device }

func (fido) Available() error { return nil }

func (d *Device) authData(application string, verify bool) []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.counter++
	sum := sha256.Sum256([]byte(application))
	flags := byte(1)
	if d.Untouched {
		flags = 0
	}
	if verify && !d.Unverified {
		flags |= 4
	}
	return binary.BigEndian.AppendUint32(append(sum[:], flags), d.counter)
}

func (f fido) Make(r hw.MakeRequest) ([]byte, error) {
	if f.d.Err != nil {
		return nil, f.d.Err
	}
	key, cose, err := f.d.generate(r.Alg)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	if err := f.d.put(fmt.Sprintf("fido-%x", id), key); err != nil {
		return nil, err
	}
	b := f.d.authData(r.Application, r.Verify)
	b[32] |= 0x40
	b = append(b, make([]byte, 16)...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(id)))
	return append(append(b, id...), cose...), nil
}

func (f fido) Assert(r hw.AssertRequest) ([]byte, []byte, error) {
	key, err := f.d.get(fmt.Sprintf("fido-%x", r.Handle))
	if err != nil {
		return nil, nil, err
	}
	data := f.d.authData(r.Application, r.Verify)
	msg := sha256.Sum256(r.Message)
	signed := append(bytes.Clone(data), msg[:]...)
	opts := crypto.Hash(0)
	if _, ok := key.(*ecdsa.PrivateKey); ok {
		sum := sha256.Sum256(signed)
		signed, opts = sum[:], crypto.SHA256
	}
	sig, err := key.Sign(rand.Reader, signed, opts)
	return data, sig, err
}

type tpm struct{ d *Device }

func (tpm) Available() error { return nil }

func (t tpm) Create(name, algorithm string, _ bool) (crypto.PublicKey, error) {
	if t.d.Err != nil {
		return nil, t.d.Err
	}
	var key crypto.Signer
	var err error
	if algorithm == hw.TPMRSA {
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	} else {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		return nil, err
	}
	return key.Public(), t.d.put(name, key)
}

func (t tpm) Sign(name string, digest []byte, hash crypto.Hash) ([]byte, error) {
	if t.d.NoSHA512 && hash == crypto.SHA512 {
		return nil, errors.New("the TPM has no SHA-512")
	}
	key, err := t.d.get(name)
	if err != nil {
		return nil, err
	}
	return sign(key, digest, hash)
}

// sign makes a signature as CNG does.
func sign(key crypto.Signer, digest []byte, hash crypto.Hash) ([]byte, error) {
	k, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return key.Sign(rand.Reader, digest, hash)
	}
	r, s, err := ecdsa.Sign(rand.Reader, k, digest)
	if err != nil {
		return nil, err
	}
	n := (k.Curve.Params().BitSize + 7) / 8
	out := make([]byte, 2*n)
	r.FillBytes(out[:n])
	s.FillBytes(out[n:])
	return out, nil
}

func (t tpm) Delete(name string) error {
	t.d.mu.Lock()
	defer t.d.mu.Unlock()
	if t.d.Dir != "" {
		return os.Remove(filepath.Join(t.d.Dir, name))
	}
	delete(t.d.keys, name)
	return nil
}

type cards struct{ d *Device }

func (cards) Available() error { return nil }

func (c cards) List() ([]hw.Card, error) {
	c.d.mu.Lock()
	defer c.d.mu.Unlock()
	if c.d.Dir != "" {
		return c.d.cardFiles()
	}
	return c.d.Cards, nil
}

func (c cards) Sign(thumbprint string, digest []byte, hash crypto.Hash) ([]byte, error) {
	key, err := c.d.get("card-" + thumbprint)
	if err != nil {
		return nil, err
	}
	return sign(key, digest, hash)
}

type cardFile struct {
	Thumbprint, Subject string
}

// Insert puts a card in with a key of its own, on the curve.
func (d *Device) Insert(subject string, curve elliptic.Curve) (thumbprint string, err error) {
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return "", err
	}
	id := make([]byte, 20)
	if _, err := rand.Read(id); err != nil {
		return "", err
	}
	thumbprint = fmt.Sprintf("%X", id)
	if err := d.put("card-"+thumbprint, key); err != nil {
		return "", err
	}
	if d.Dir == "" {
		d.Cards = append(d.Cards, hw.Card{Thumbprint: thumbprint, Subject: subject, Public: key.Public()})
		return thumbprint, nil
	}
	b, err := json.Marshal(cardFile{thumbprint, subject})
	if err != nil {
		return "", err
	}
	return thumbprint, os.WriteFile(filepath.Join(d.Dir, thumbprint+".card"), b, 0o600)
}

func (d *Device) cardFiles() ([]hw.Card, error) {
	names, _ := filepath.Glob(filepath.Join(d.Dir, "*.card"))
	var out []hw.Card
	for _, name := range names {
		var c cardFile
		b, err := os.ReadFile(name)
		if err != nil || json.Unmarshal(b, &c) != nil {
			continue
		}
		der, err := os.ReadFile(filepath.Join(d.Dir, "card-"+c.Thumbprint))
		if err != nil {
			continue
		}
		key, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			continue
		}
		out = append(out, hw.Card{Thumbprint: c.Thumbprint, Subject: c.Subject, Public: key.(crypto.Signer).Public()})
	}
	return out, nil
}
