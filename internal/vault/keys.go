package vault

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/hw"
	ssh "golang.org/x/crypto/ssh"
)

// marshalPrivateKey serializes a private key (as in agent.AddedKey) to bytes
// for storage. Ed25519 is stored as the seed; RSA, ECDSA and other PKCS#8
// key types are marshalled with x509.MarshalPKCS8PrivateKey.
func marshalPrivateKey(key interface{}) ([]byte, error) {
	switch k := key.(type) {
	case *hw.Key:
		block, err := hw.MarshalPrivateKey(k, "")
		if err != nil {
			return nil, fmt.Errorf("vault: %w", err)
		}
		return pem.EncodeToMemory(block), nil
	case ed25519.PrivateKey:
		return k.Seed(), nil
	case *ed25519.PrivateKey:
		if k != nil {
			return k.Seed(), nil
		}
		return nil, errors.New("vault: nil ed25519 private key")
	default:
		b, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, fmt.Errorf("vault: marshal PKCS8 key: %w", err)
		}
		return b, nil
	}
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
	plain, err := decryptBlob(a.masterKey, id.EncryptedBlob)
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
