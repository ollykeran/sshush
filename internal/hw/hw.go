// Package hw has SSH keys that cannot be copied off the device that made them:
// security keys (FIDO2), the TPM, and smartcards. What sshush holds of one is a
// [Key], which says how to have the device sign, and is no secret.
//
// The devices are behind interfaces ([Authenticator], [TPM] and [Cards]), which
// Windows implements. Tests, and builds with the hwemu tag, put the emulated
// ones of package hwemu in their place.
package hw

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ollykeran/sshush/internal/openssh"
	"github.com/ollykeran/sshush/internal/winhello"
	ssh "golang.org/x/crypto/ssh"
)

// Kinds of [Key].
const (
	KindFIDO = "fido"
	KindTPM  = "tpm"
	KindCard = "card"
)

// Values of [Key.Protect].
const (
	// ProtectPIN is a TPM key with a PIN, which Windows asks for and the TPM
	// checks.
	ProtectPIN = "pin"
	// ProtectHello is a TPM key that sshush asks Windows Hello about first.
	// Another program of the user's could use the key without.
	ProtectHello = "hello"
)

// SignTimeout is how long the user has to touch a key, or give a PIN.
var SignTimeout = 60 * time.Second

var (
	// ErrUnavailable reports a device this computer, or this build, has not.
	ErrUnavailable = errors.New("not available here")
	// ErrTimeout reports that the user did not answer in time.
	ErrTimeout = errors.New("nobody touched the key or gave its PIN in time")
	// ErrCancelled reports that the user, or Windows, cancelled.
	ErrCancelled = errors.New("cancelled, or not allowed")
	// ErrGone reports that the device does not have the key.
	ErrGone = errors.New("the device does not have the key")
	// ErrNotExportable reports an attempt to take a key off its device.
	ErrNotExportable = errors.New("the key is in hardware and cannot be exported")
)

// Key is a key in hardware. It stands where a private key would, in an
// agent.AddedKey among others; [NewSigner] signs with it.
type Key struct {
	Kind   string
	Public ssh.PublicKey
	// SK is a security key's key.
	SK *openssh.SKKey
	// Name is what the TPM calls its key, and Protect what each use needs.
	Name    string
	Protect string
	// Thumbprint is a smartcard's certificate.
	Thumbprint string
}

// FromSK is the Key for what a security key's private key file holds.
func FromSK(k *openssh.SKKey) *Key { return &Key{Kind: KindFIDO, Public: k.Public, SK: k} }

// Keeping is k, asking for no less at each use than old, the same key as it was
// added before.
func (k *Key) Keeping(old *Key) *Key {
	out := *k
	if out.Protect == "" {
		out.Protect = old.Protect
	}
	if k.SK != nil && old.SK != nil {
		sk := *k.SK
		sk.Flags |= old.SK.Flags
		out.SK = &sk
	}
	return &out
}

// Info is what there is to tell of a hardware key.
type Info struct {
	Kind  string `json:"kind"`
	Touch bool   `json:"touch,omitempty"`
	PIN   bool   `json:"pin,omitempty"`
	Hello bool   `json:"hello,omitempty"`
}

// Info describes k.
func (k *Key) Info() Info {
	i := Info{Kind: k.Kind, PIN: k.Protect == ProtectPIN, Hello: k.Protect == ProtectHello}
	if k.SK != nil {
		i.Touch, i.PIN = k.SK.Flags&openssh.SKFlagTouch != 0, k.SK.Flags&openssh.SKFlagVerify != 0
	}
	return i
}

// Device names the device, for a badge.
func (i Info) Device() string {
	switch i.Kind {
	case KindFIDO:
		return "security key"
	case KindTPM:
		return "TPM"
	case KindCard:
		return "smartcard"
	}
	return "hardware"
}

func (i Info) String() string {
	var needs []string
	if i.Touch {
		needs = append(needs, "touch")
	}
	if i.PIN {
		needs = append(needs, "PIN")
	}
	if i.Hello {
		needs = append(needs, "Windows Hello")
	}
	if len(needs) == 0 {
		return i.Device()
	}
	return i.Device() + ", requires " + strings.Join(needs, " and ")
}

// Prompt is what the user is told when the key is about to be used, to be
// followed by the key's name, or "" when nothing is asked of them.
func (i Info) Prompt() string {
	switch {
	case i.Touch:
		return "Touch your security key to use"
	case i.PIN, i.Kind == KindCard:
		return "Windows may ask for the " + i.Device() + "'s PIN to use"
	case i.Hello:
		return "Windows Hello asks about using"
	}
	return ""
}

// Providers are the devices keys are in. One that is nil is not there.
type Providers struct {
	FIDO  Authenticator
	TPM   TPM
	Cards Cards
	// Verify has Windows Hello make sure of the user.
	Verify func(message string) error
}

var providers atomic.Pointer[Providers]

func current() Providers {
	if p := providers.Load(); p != nil {
		return *p
	}
	p := system()
	p.Verify = winhello.Verify
	return p
}

// Use puts p in place of the system's devices, until restore is called.
func Use(p Providers) (restore func()) {
	old := providers.Swap(&p)
	return func() { providers.Store(old) }
}

// Available reports whether there is a device of this kind to use, or why not.
func Available(kind string) error {
	p := current()
	switch {
	case kind == KindFIDO && p.FIDO != nil:
		return p.FIDO.Available()
	case kind == KindTPM && p.TPM != nil:
		return p.TPM.Available()
	case kind == KindCard && p.Cards != nil:
		return p.Cards.Available()
	}
	return fmt.Errorf("%s: %w", Info{Kind: kind}.Device(), ErrUnavailable)
}

// NewSigner is ssh.NewSignerFromKey for a key that may be in hardware.
func NewSigner(raw any) (ssh.Signer, error) {
	if k, ok := raw.(*Key); ok {
		if err := k.check(); err != nil {
			return nil, err
		}
		return signer{k}, nil
	}
	return ssh.NewSignerFromKey(raw)
}

// tpmName is what TPM keys of ours are called. A reference can come from
// anyone who can add a key to the agent, and must not be a way to have it use
// other programs' keys, or the one that unlocks the vault.
var tpmName = regexp.MustCompile(`^sshush-ssh-[0-9a-f]{32}$`)

func (k *Key) check() error {
	bad := fmt.Errorf("not a key sshush can use in a %s", Info{Kind: k.Kind}.Device())
	if k.Public == nil {
		return bad
	}
	switch t := k.Public.Type(); k.Kind {
	case KindFIDO:
		if k.SK == nil || !openssh.IsSKType(t) || !bytes.Equal(k.SK.Public.Marshal(), k.Public.Marshal()) || !strings.HasPrefix(k.SK.Application, "ssh:") {
			return bad
		}
	case KindTPM:
		if !tpmName.MatchString(k.Name) || !slices.Contains([]string{"", ProtectPIN, ProtectHello}, k.Protect) ||
			t != ssh.KeyAlgoECDSA256 && t != ssh.KeyAlgoRSA {
			return bad
		}
	case KindCard:
		if k.Thumbprint == "" {
			return bad
		}
	default:
		return bad
	}
	return nil
}

type signer struct{ key *Key }

// InfoOf describes the key s signs with, when that is in hardware.
func InfoOf(s ssh.Signer) (Info, bool) {
	if h, ok := s.(signer); ok {
		return h.key.Info(), true
	}
	return Info{}, false
}

func (s signer) PublicKey() ssh.PublicKey { return s.key.Public }

// Sign never signs with SHA-1: an RSA key's signature is rsa-sha2-256's.
func (s signer) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	return s.SignWithAlgorithm(nil, data, "")
}

func (s signer) SignWithAlgorithm(_ io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	type result struct {
		sig *ssh.Signature
		err error
	}
	done, limit := make(chan result, 1), SignTimeout
	go func() {
		sig, err := s.key.sign(data, algorithm, limit)
		done <- result{sig, err}
	}()
	// The devices are told of the timeout, but not all of them keep to it.
	timeout := time.NewTimer(limit + time.Second)
	defer timeout.Stop()
	var r result
	select {
	case r = <-done:
	case <-timeout.C:
		r.err = ErrTimeout
	}
	if r.err == nil {
		// Whatever made it, only this key's signature leaves here.
		if err := s.key.Public.Verify(data, r.sig); err != nil {
			r.err = fmt.Errorf("the signature is not by this key: %w", err)
		}
	}
	if r.err != nil {
		return nil, fmt.Errorf("sign with the %s: %w", s.key.Info().Device(), r.err)
	}
	return r.sig, nil
}

func (k *Key) sign(data []byte, algorithm string, limit time.Duration) (*ssh.Signature, error) {
	if err := Available(k.Kind); err != nil {
		return nil, err
	}
	p := current()
	if k.Kind == KindFIDO {
		if algorithm != "" && algorithm != k.Public.Type() {
			return nil, fmt.Errorf("signature algorithm %q is not the key's", algorithm)
		}
		return k.assert(p.FIDO, data, limit)
	}
	if k.Protect == ProtectHello {
		if p.Verify == nil {
			return nil, ErrUnavailable
		}
		if err := p.Verify("Use an SSH key kept in this PC's TPM"); err != nil {
			return nil, err
		}
	}
	format, hash, err := k.algorithm(algorithm)
	if err != nil {
		return nil, err
	}
	h := hash.New()
	h.Write(data)
	var blob []byte
	if k.Kind == KindTPM {
		blob, err = p.TPM.Sign(k.Name, h.Sum(nil), hash)
	} else {
		blob, err = p.Cards.Sign(k.Thumbprint, h.Sum(nil), hash)
	}
	if err != nil {
		return nil, err
	}
	if k.Public.Type() != ssh.KeyAlgoRSA {
		if blob, err = ecdsaBlob(blob); err != nil {
			return nil, err
		}
	}
	return &ssh.Signature{Format: format, Blob: blob}, nil
}

func (k *Key) algorithm(algorithm string) (format string, hash crypto.Hash, err error) {
	t := k.Public.Type()
	switch {
	case t == ssh.KeyAlgoRSA && (algorithm == "" || algorithm == ssh.KeyAlgoRSASHA256):
		return ssh.KeyAlgoRSASHA256, crypto.SHA256, nil
	case t == ssh.KeyAlgoRSA && algorithm == ssh.KeyAlgoRSASHA512:
		return algorithm, crypto.SHA512, nil
	case t == ssh.KeyAlgoRSA || algorithm != "" && algorithm != t:
		return "", 0, fmt.Errorf("signature algorithm %q is not supported", algorithm)
	case t == ssh.KeyAlgoECDSA256:
		return t, crypto.SHA256, nil
	case t == ssh.KeyAlgoECDSA384:
		return t, crypto.SHA384, nil
	case t == ssh.KeyAlgoECDSA521:
		return t, crypto.SHA512, nil
	}
	return "", 0, fmt.Errorf("a %s key is not supported", t)
}

// ref is the file that stands for a TPM key.
type ref struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Public  []byte `json:"public"`
	Protect string `json:"protect,omitempty"`
	Comment string `json:"comment,omitempty"`
}

// IsRef reports whether data is a file that stands for a TPM key.
func IsRef(data []byte) bool { return openssh.IsHardwareRef(data) }

// Parse reads a security key's private key file, or the file that stands for a
// TPM key. ok is false when data is neither. Errors are as of
// [openssh.ParseSKFile].
func Parse(data, passphrase []byte) (k *Key, comment string, ok bool, err error) {
	if IsRef(data) {
		block, _ := pem.Decode(data)
		var r ref
		if err := json.Unmarshal(block.Bytes, &r); err != nil {
			return nil, "", true, fmt.Errorf("hardware key: %w", err)
		}
		pub, err := ssh.ParsePublicKey(r.Public)
		if err != nil {
			return nil, "", true, fmt.Errorf("hardware key: %w", err)
		}
		k = &Key{Kind: r.Kind, Public: pub, Name: r.Name, Protect: r.Protect}
		// Smartcards are for the config to name, on the PC they are used on.
		if err := k.check(); err != nil || k.Kind != KindTPM {
			return nil, "", true, errors.New("not a TPM key that sshush made")
		}
		return k, r.Comment, true, nil
	}
	if !openssh.IsSKFile(data) {
		return nil, "", false, nil
	}
	sk, comment, err := openssh.ParseSKFile(data, passphrase)
	if err != nil {
		return nil, "", true, err
	}
	k = FromSK(sk)
	return k, comment, true, k.check()
}

// MarshalPrivateKey is ssh.MarshalPrivateKey for a key that may be in
// hardware: what a file of it holds is how to have the device sign.
func MarshalPrivateKey(raw any, comment string) (*pem.Block, error) {
	k, ok := raw.(*Key)
	if !ok {
		return ssh.MarshalPrivateKey(raw, comment)
	}
	switch k.Kind {
	case KindFIDO:
		return openssh.MarshalSKFile(k.SK, comment, nil)
	case KindTPM:
		b, err := json.Marshal(ref{k.Kind, k.Name, k.Public.Marshal(), k.Protect, comment})
		return &pem.Block{Type: openssh.HardwareRefType, Bytes: b}, err
	}
	return nil, ErrNotExportable
}

// MarshalPrivateKeyWithPassphrase is the same for a file protected by a
// passphrase, which one that stands for a TPM key cannot be.
func MarshalPrivateKeyWithPassphrase(raw any, comment string, passphrase []byte) (*pem.Block, error) {
	k, ok := raw.(*Key)
	if !ok {
		return ssh.MarshalPrivateKeyWithPassphrase(raw, comment, passphrase)
	}
	if k.Kind == KindFIDO {
		return openssh.MarshalSKFile(k.SK, comment, passphrase)
	}
	return nil, fmt.Errorf("%w; the file holds nothing secret, so it takes no passphrase", ErrNotExportable)
}

// sshPublic is pub as SSH has it, if it is of a kind that can be used.
func sshPublic(pub crypto.PublicKey) (ssh.PublicKey, error) {
	switch pub.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey:
		return ssh.NewPublicKey(pub)
	}
	return nil, fmt.Errorf("a %T cannot be used for SSH", pub)
}
