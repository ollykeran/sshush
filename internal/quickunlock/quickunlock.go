// Package quickunlock unlocks the vault without its passphrase, with a key
// that only this device gives out: to whoever Windows Hello has made sure of,
// to whoever knows the PIN of a TPM key, or to the signed-in user.
//
// What it keeps is an [Enrollment], a file beside the config and apart from
// the vault, so that no backup or copy of the vault carries it. In it is the
// vault's master key, wrapped under a key that is nowhere on disk. The
// passphrase stays what the vault is encrypted under, and always works.
package quickunlock

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ollykeran/sshush/internal/secfile"
	"github.com/ollykeran/sshush/internal/winhello"
)

// Method is how the wrapping key is come by.
type Method string

// The methods.
const (
	Hello  Method = "hello"   // Windows Hello: face, fingerprint or PIN
	TPM    Method = "tpm"     // a TPM key with a PIN of its own
	SignIn Method = "sign-in" // DPAPI: nothing is asked of the signed-in user
)

func (m Method) String() string {
	switch m {
	case Hello:
		return "Windows Hello"
	case TPM:
		return "a TPM key with a PIN"
	case SignIn:
		return "automatically at sign-in"
	}
	return string(m)
}

// Asks reports whether the method asks the user.
func (m Method) Asks() bool { return m == Hello || m == TPM }

var (
	// ErrNone means that quick unlock is not turned on.
	ErrNone = errors.New("quick unlock is not turned on")
	// ErrUnavailable means that this device cannot do it, or not now.
	ErrUnavailable = winhello.ErrUnavailable
)

const (
	fileName = "hello.bin"
	keyLen   = 32
	version  = 1
)

// File is where the enrollment is kept for the config in dir.
func File(dir string) string { return filepath.Join(dir, fileName) }

// FileFor is File for the vault of a profile, or with "" for the main one.
func FileFor(dir, profile string) string {
	if profile == "" {
		return File(dir)
	}
	return filepath.Join(dir, "hello-"+profile+".bin")
}

// Enrollment is what is kept.
type Enrollment struct {
	Version int    `json:"version"`
	Method  Method `json:"method"`
	VaultID []byte `json:"vault_id"` // see vault.ID
	// Wrapped is the vault's master key, under the wrapping key.
	Wrapped []byte `json:"wrapped"`
	// Challenge is what Windows Hello signs; the wrapping key is derived
	// from the signature.
	Challenge []byte `json:"challenge,omitempty"`
	// Sealed is the wrapping key as the TPM or DPAPI encrypted it.
	Sealed []byte `json:"sealed,omitempty"`
}

// Load reads the enrollment at path, or reports [ErrNone].
func Load(path string) (*Enrollment, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) || path == "" {
		return nil, ErrNone
	}
	if err != nil {
		return nil, err
	}
	var e Enrollment
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", path, err)
	}
	if e.Version != version || len(e.VaultID) == 0 {
		return nil, fmt.Errorf("%s was written by another version of sshush", path)
	}
	return &e, nil
}

// Save writes e to path, readable only by the current user.
func (e *Enrollment) Save(path string) error {
	data, err := json.MarshalIndent(e, "", "    ")
	if err != nil {
		return err
	}
	if err := secfile.MkdirAll(filepath.Dir(path)); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := secfile.WriteFile(tmp, data); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// For reports whether e is for the vault id, as it is now.
func (e *Enrollment) For(id []byte) bool { return len(id) > 0 && bytes.Equal(e.VaultID, id) }

// keyName is what the device calls the key of the vault id.
func keyName(id []byte) string { return fmt.Sprintf("sshush-vault-%x", id) }

// Device is what gives out the wrapping keys.
type Device interface {
	Available(Method) error
	// CreateKey makes a key for Windows Hello to sign with, and Sign signs
	// with it, alike each time. Both ask the user.
	CreateKey(name string) error
	Sign(name string, challenge []byte) ([]byte, error)
	// Seal encrypts a secret with a new TPM key or with DPAPI, and Open
	// decrypts it.
	Seal(m Method, name string, secret, entropy []byte) ([]byte, error)
	Open(m Method, name string, sealed, entropy []byte) ([]byte, error)
	Delete(m Method, name string) error
}

// Windows is the device this runs on. Off Windows it has nothing to offer.
var Windows Device = windowsDevice{}

type windowsDevice struct{}

func (windowsDevice) Available(m Method) error {
	switch m {
	case Hello:
		return winhello.KeyAvailable()
	case TPM:
		return winhello.TPMAvailable()
	case SignIn:
		_, err := winhello.Protect([]byte{1}, nil)
		return err
	}
	return ErrUnavailable
}

func (windowsDevice) CreateKey(name string) error { return winhello.CreateKey(name) }

func (windowsDevice) Sign(name string, challenge []byte) ([]byte, error) {
	return winhello.Sign(name, challenge)
}

func (windowsDevice) Seal(m Method, name string, secret, entropy []byte) ([]byte, error) {
	if m == TPM {
		return winhello.TPMSeal(name, secret)
	}
	return winhello.Protect(secret, entropy)
}

func (windowsDevice) Open(m Method, name string, sealed, entropy []byte) ([]byte, error) {
	if m == TPM {
		return winhello.TPMOpen(name, sealed)
	}
	return winhello.Unprotect(sealed, entropy)
}

func (windowsDevice) Delete(m Method, name string) error {
	switch m {
	case Hello:
		return winhello.DeleteKey(name)
	case TPM:
		return winhello.TPMDelete(name)
	}
	return nil
}

// Best is the method that asks the user to use on d: Windows Hello, or where
// that is not set up the TPM.
func Best(d Device) (Method, error) {
	err := d.Available(Hello)
	if err == nil {
		return Hello, nil
	}
	if d.Available(TPM) == nil {
		return TPM, nil
	}
	return "", err
}

// Enroll makes an enrollment for the vault id, with its wrapping key, which
// the caller has the master key wrapped under and then clears. It asks the
// user.
func Enroll(d Device, m Method, id []byte) (*Enrollment, []byte, error) {
	if err := d.Available(m); err != nil {
		return nil, nil, err
	}
	e := &Enrollment{Version: version, Method: m, VaultID: bytes.Clone(id)}
	if m == Hello {
		e.Challenge = make([]byte, keyLen)
		_, _ = rand.Read(e.Challenge)
		if err := d.CreateKey(keyName(id)); err != nil {
			return nil, nil, err
		}
		key, err := e.Key(d)
		if err != nil {
			e.Forget(d)
			return nil, nil, err
		}
		return e, key, nil
	}
	key := make([]byte, keyLen)
	_, _ = rand.Read(key)
	sealed, err := d.Seal(m, keyName(id), key, id)
	if err != nil {
		clear(key)
		e.Forget(d)
		return nil, nil, err
	}
	e.Sealed = sealed
	return e, key, nil
}

// Key is the wrapping key, for the caller to clear. It asks the user, unless
// the method does not.
func (e *Enrollment) Key(d Device) ([]byte, error) {
	name := keyName(e.VaultID)
	switch e.Method {
	case Hello:
		sig, err := d.Sign(name, e.Challenge)
		if err != nil {
			return nil, err
		}
		defer clear(sig)
		return hkdf.Key(sha256.New, sig, e.Challenge, "sshush vault unlock v1 "+name, keyLen)
	case TPM, SignIn:
		key, err := d.Open(e.Method, name, e.Sealed, e.VaultID)
		if err == nil && len(key) != keyLen {
			clear(key)
			err = errors.New("the key that was kept is damaged")
		}
		return key, err
	}
	return nil, fmt.Errorf("quick unlock by %q is not known to this version of sshush", e.Method)
}

// Forget has the device delete the key of e, as far as it will.
func (e *Enrollment) Forget(d Device) { _ = d.Delete(e.Method, keyName(e.VaultID)) }
