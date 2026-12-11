package vault

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/securemem"
	"github.com/ollykeran/sshush/internal/securesign"
	ssh "golang.org/x/crypto/ssh"
)

// marshalPrivateKey serializes a private key (as in agent.AddedKey) to bytes
// for storage, for the caller to free: Ed25519 as its seed, RSA and ECDSA as
// PKCS#8 (written in secure memory: see securesign.MarshalKey), a key in
// hardware as the PEM that stands for it.
func marshalPrivateKey(key interface{}) ([]byte, error) {
	switch k := key.(type) {
	case *hw.Key:
		block, err := hw.MarshalPrivateKey(k, "")
		if err != nil {
			return nil, fmt.Errorf("vault: %w", err)
		}
		return pem.EncodeToMemory(block), nil
	case ed25519.PrivateKey:
		return seedOf(k)
	case *ed25519.PrivateKey:
		if k != nil {
			return seedOf(*k)
		}
		return nil, errors.New("vault: nil ed25519 private key")
	case *rsa.PrivateKey:
		if k.Precomputed.Qinv == nil {
			k.Precompute()
		}
		return securesign.MarshalKey(k)
	case *ecdsa.PrivateKey:
		return securesign.MarshalKey(k)
	default:
		return nil, fmt.Errorf("vault: unsupported private key type %T", key)
	}
}

// seedOf is k's seed, in secure memory (ed25519's Seed copies it onto the heap).
func seedOf(k ed25519.PrivateKey) ([]byte, error) {
	if len(k) != ed25519.PrivateKeySize {
		return nil, errors.New("vault: malformed ed25519 private key")
	}
	seed := securemem.New(ed25519.SeedSize)
	copy(seed, k[:ed25519.SeedSize])
	return seed, nil
}

// newKey is a private key being added: its public key, and its private key
// in the encoding the vault keeps it in, in secure memory, or for a key in
// hardware the key itself, whose encoding depends on what the vault has.
type newKey struct {
	pub     ssh.PublicKey
	raw     *hw.Key
	encoded []byte
	comment string
}

// newKeyOf is raw being added. It does not keep raw, unless it is in hardware.
func newKeyOf(raw any, comment string) (newKey, error) {
	signer, err := hw.NewSigner(raw)
	if err != nil {
		return newKey{}, fmt.Errorf("vault: create signer: %w", err)
	}
	k := newKey{pub: signer.PublicKey(), comment: comment}
	if h, ok := raw.(*hw.Key); ok {
		k.raw = h
		return k, nil
	}
	if k.encoded, err = marshalPrivateKey(raw); err != nil {
		return newKey{}, fmt.Errorf("vault: marshal private key: %w", err)
	}
	return k, nil
}

// newKeyFromPEM is the key in a private key file. One OpenSSH key file is
// read in secure memory (securesign.ReadPEM); any other is parsed and the
// key it made zeroed after.
func newKeyFromPEM(pemData []byte) (newKey, error) {
	if p, err := securesign.ReadPEM(pemData); err == nil {
		return newKey{pub: p.Public, encoded: p.Encoded, comment: p.Comment}, nil
	} else if err != securesign.ErrNotHandled {
		return newKey{}, fmt.Errorf("vault: %w", err)
	}
	added, err := addedKeyFromPEM(pemData)
	if err != nil {
		return newKey{}, err
	}
	if _, ok := added.PrivateKey.(*hw.Key); !ok {
		defer securemem.WipeKey(added.PrivateKey)
	}
	return newKeyOf(added.PrivateKey, added.Comment)
}

// free zeroes k's private key.
func (k newKey) free() { securemem.Free(k.encoded) }

// encodedFor is k's private key as it is to be kept under fp: for the caller
// to free. Called with a.mu held.
func (a *VaultAgent) encodedFor(k newKey, fp string) ([]byte, *hw.Info, error) {
	if k.raw == nil {
		b := securemem.New(len(k.encoded))
		copy(b, k.encoded)
		return b, nil, nil
	}
	raw := a.keepProtection(k.raw, fp)
	b, err := marshalPrivateKey(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("vault: marshal private key: %w", err)
	}
	return b, hardwareOf(raw), nil
}

// unmarshalPrivateKey deserializes bytes produced by marshalPrivateKey back
// into a key usable with hw.NewSigner.
func unmarshalPrivateKey(seed []byte, keyType string) (interface{}, error) {
	if k, _, ok, err := hw.Parse(seed, nil); ok {
		if err != nil {
			return nil, fmt.Errorf("vault: %w", err)
		}
		return k, nil
	}
	if keyType == "ssh-ed25519" {
		if len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("vault: invalid ed25519 seed length %d (expected %d)", len(seed), ed25519.SeedSize)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	}
	key, err := x509.ParsePKCS8PrivateKey(seed)
	if err != nil {
		return nil, fmt.Errorf("vault: parse PKCS8 key: %w", err)
	}
	return key, nil
}

// hardwareOf describes the device raw is in, nil for none.
func hardwareOf(raw any) *hw.Info {
	k, ok := raw.(*hw.Key)
	if !ok {
		return nil
	}
	info := k.Info()
	return &info
}

// Hardware implements [agent.HardwareKeeper].
func (a *VaultAgent) Hardware(fp string) (hw.Info, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if id, ok := a.identity(fp); ok && id.Hardware != nil && a.masterKey != nil {
		return *id.Hardware, true
	}
	return hw.Info{}, false
}

// Locked implements [agent.HardwareKeeper].
func (a *VaultAgent) Locked() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.masterKey == nil
}

// keepProtection is raw, asking for no less at each use than the identity
// there is already, if that is the same key in hardware. The caller holds a.mu.
func (a *VaultAgent) keepProtection(raw any, fp string) any {
	k, ok := raw.(*hw.Key)
	id, stored := a.identity(fp)
	if !ok || !stored || id.Hardware == nil {
		return raw
	}
	plain, err := a.decrypt(id.EncryptedBlob)
	if err != nil {
		return raw
	}
	old, _, ok, err := hw.Parse(plain, nil)
	if !ok || err != nil {
		return raw
	}
	return k.Keeping(old)
}

var _ agent.HardwareKeeper = (*VaultAgent)(nil)

// fingerprint returns a stable identifier for the public key (e.g. for vault identity key).
// A certificate has that of its key.
func fingerprint(pub ssh.PublicKey) string {
	return agent.KeyFingerprint(pub)
}
