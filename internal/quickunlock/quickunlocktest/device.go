// Package quickunlocktest stands in for the device in tests of quick unlock.
package quickunlocktest

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"github.com/ollykeran/sshush/internal/quickunlock"
)

// Device is a [quickunlock.Device] that asks nobody.
type Device struct {
	Missing map[quickunlock.Method]bool // what it cannot do
	Keys    map[string][]byte           // the keys made, by name
	Asked   int                         // how often the user would have been asked to unlock
	Fail    error                       // what using a key fails with, if anything
}

// New is a Device that can do everything.
func New() *Device {
	return &Device{Missing: map[quickunlock.Method]bool{}, Keys: map[string][]byte{}}
}

var errNoKey = errors.New("no such key")

// Available implements [quickunlock.Device].
func (d *Device) Available(m quickunlock.Method) error {
	if d.Missing[m] {
		return quickunlock.ErrUnavailable
	}
	return nil
}

// CreateKey implements [quickunlock.Device].
func (d *Device) CreateKey(name string) error {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	d.Keys[name] = key
	return nil
}

// Sign implements [quickunlock.Device].
func (d *Device) Sign(name string, challenge []byte) ([]byte, error) {
	d.Asked++
	if d.Fail != nil {
		return nil, d.Fail
	}
	key, ok := d.Keys[name]
	if !ok {
		return nil, errNoKey
	}
	h := hmac.New(sha256.New, key)
	h.Write(challenge)
	return h.Sum(nil), nil
}

// Seal implements [quickunlock.Device].
func (d *Device) Seal(m quickunlock.Method, name string, secret, entropy []byte) ([]byte, error) {
	if d.Fail != nil {
		return nil, d.Fail
	}
	if m == quickunlock.TPM {
		_ = d.CreateKey(name)
	}
	return xor(secret), nil
}

// Open implements [quickunlock.Device].
func (d *Device) Open(m quickunlock.Method, name string, sealed, entropy []byte) ([]byte, error) {
	if d.Fail != nil {
		return nil, d.Fail
	}
	if m == quickunlock.TPM {
		d.Asked++
		if _, ok := d.Keys[name]; !ok {
			return nil, errNoKey
		}
	}
	return xor(sealed), nil
}

// Delete implements [quickunlock.Device].
func (d *Device) Delete(_ quickunlock.Method, name string) error {
	delete(d.Keys, name)
	return nil
}

func xor(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[i] ^ 0x5a
	}
	return out
}
