package vault

import (
	"crypto/sha256"
	"errors"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/kdf"
	"github.com/ollykeran/sshush/internal/securemem"
	"github.com/ollykeran/sshush/internal/securewire"
	ssh "golang.org/x/crypto/ssh"
)

// Quick unlock (see package quickunlock) wraps the master key under a key only
// this device can come by. The wrapping and unwrapping are done here, in the
// agent: the front end holds the wrapping key, and never the master key.
//
// The wrapped key is kept out of the vault file, so that no copy of the vault
// carries it. A change of the passphrase makes a new master key, so a wrapped
// one does not outlive it.

// ID identifies a vault as it is under its present passphrase: a change of the
// passphrase changes it, as does importing another vault. It is nil for a
// vault that has not been initialized, and is no secret.
func ID(store *VaultStore) []byte {
	meta := store.GetMetadata()
	if meta == nil || len(meta.Salt) == 0 {
		return nil
	}
	sum := sha256.Sum256(append([]byte("sshush vault id\x00"), meta.Salt...))
	return sum[:16]
}

// WrappedKey is the master key of the vault VaultID names, wrapped.
type WrappedKey struct {
	VaultID []byte
	Wrapped []byte
}

type wrapRequestWire struct {
	CredKind   uint8
	Credential []byte
	Key        []byte
}

type unwrapRequestWire struct {
	Key     []byte
	Wrapped []byte
}

var errBadWrapKey = errors.New("vault: a wrapping key is 32 bytes")

// WrapMasterKey proves cred against the vault in store and returns its master
// key wrapped under key.
func WrapMasterKey(store *VaultStore, cred Credential, key []byte) (WrappedKey, error) {
	if len(key) != kdf.KeyLen {
		return WrappedKey{}, errBadWrapKey
	}
	masterKey, err := masterKeyFrom(store.GetMetadata(), cred)
	if err != nil {
		return WrappedKey{}, err
	}
	defer wipe(masterKey)
	wrapped, err := encryptBlob(key, masterKey)
	if err != nil {
		return WrappedKey{}, err
	}
	return WrappedKey{VaultID: ID(store), Wrapped: wrapped}, nil
}

// UnlockWrapped unlocks the vault with its master key wrapped under key.
func (a *VaultAgent) UnlockWrapped(key, wrapped []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.masterKey != nil {
		return errAgentNotLocked
	}
	a.adopt()
	masterKey, err := decryptBlob(key, wrapped)
	if err != nil {
		return errWrongPassphrase
	}
	meta := a.store.GetMetadata()
	if meta == nil || !opensCanary(meta, masterKey) {
		wipe(masterKey)
		return errWrongPassphrase
	}
	a.setMasterKey(masterKey)
	return nil
}

func opensCanary(meta *VaultMetadata, masterKey []byte) bool {
	canary, err := decryptBlob(masterKey, meta.Canary)
	return err == nil && kdf.ConstantTimeCompare(canary, []byte(canaryPlaintext))
}

// setMasterKey takes masterKey over, zeroing it, in place of the one held; nil
// is none, and so locked. The caller holds a.mu.
func (a *VaultAgent) setMasterKey(masterKey []byte) {
	if a.masterKey != nil && masterKey == nil {
		// Locking: what using keys left in freed memory goes too.
		defer securemem.Purge()
	}
	a.masterKey.Destroy()
	a.masterKey, a.unlockedAt = nil, time.Time{}
	if len(masterKey) > 0 {
		// Sealed between uses: see securemem.Sealed. It takes masterKey
		// over, and fails only for an empty one.
		a.masterKey, _ = securemem.Seal(masterKey)
		a.unlockedAt = time.Now().Round(0)
	}
}

// encrypt is encryptBlob under the master key, which must be held. The
// caller holds a.mu.
func (a *VaultAgent) encrypt(plain []byte) (out []byte, err error) {
	err = a.masterKey.Open(func(key []byte) (err error) {
		out, err = encryptBlob(key, plain)
		return err
	})
	return out, err
}

// decrypt is decryptBlob under the master key, which must be held. The
// caller holds a.mu.
func (a *VaultAgent) decrypt(ciphertext []byte) (out []byte, err error) {
	err = a.masterKey.Open(func(key []byte) (err error) {
		out, err = decryptBlob(key, ciphertext)
		return err
	})
	return out, err
}

// decryptSecure is decryptBlobSecure under the master key, which must be
// held. The caller holds a.mu.
func (a *VaultAgent) decryptSecure(ciphertext []byte) (out []byte, err error) {
	err = a.masterKey.Open(func(key []byte) (err error) {
		out, err = decryptBlobSecure(key, ciphertext)
		return err
	})
	return out, err
}

// UnlockedSince is when the vault was unlocked, by the wall clock, or false
// while it is locked.
func (a *VaultAgent) UnlockedSince() (time.Time, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.unlockedAt, a.masterKey != nil
}

func (a *VaultAgent) wrapMasterKeyOp(payload []byte) []byte {
	var w wrapRequestWire
	if err := ssh.Unmarshal(payload, &w); err != nil || len(w.Key) != kdf.KeyLen {
		return agent.EncodeOpResponse(agent.StatusBadRequest, nil)
	}
	cred, err := credentialFromWire(w.CredKind, w.Credential)
	if err != nil {
		return agent.EncodeOpResponse(agent.StatusBadRequest, nil)
	}
	// Against a change of the passphrase in the middle of it.
	a.mu.RLock()
	defer a.mu.RUnlock()
	k, err := WrapMasterKey(a.store, cred, w.Key)
	if err != nil {
		return resultFor(err)
	}
	return agent.EncodeOpResponse(agent.StatusOK, ssh.Marshal(k))
}

func (a *VaultAgent) unlockWrappedOp(payload []byte) []byte {
	var w unwrapRequestWire
	if err := ssh.Unmarshal(payload, &w); err != nil || len(w.Key) != kdf.KeyLen {
		return agent.EncodeOpResponse(agent.StatusBadRequest, nil)
	}
	return resultFor(a.UnlockWrapped(w.Key, w.Wrapped))
}

// WrapMasterKeyOp has the vault agent behind s wrap its master key under key,
// proving the right to with cred: an agent being unlocked is not enough.
func WrapMasterKeyOp(s *agent.Session, cred Credential, key []byte) (WrappedKey, error) {
	kind, secret := credentialWire(cred)
	payload := securewire.Build(securewire.Byte(kind), securewire.String(secret), securewire.String(key))
	defer securemem.Free(payload)
	data, err := s.Op(agent.OpWrapMasterKey, payload)
	if err != nil {
		return WrappedKey{}, err
	}
	var k WrappedKey
	err = ssh.Unmarshal(data, &k)
	return k, err
}

// UnlockWrappedOp unlocks the vault behind s with its master key wrapped under
// key. A wrapped key that does not open it, such as one from before its
// passphrase was changed, reports [agent.ErrWrongPassphrase].
func UnlockWrappedOp(s *agent.Session, key, wrapped []byte) error {
	payload := securewire.Build(securewire.String(key), securewire.String(wrapped))
	defer securemem.Free(payload)
	_, err := s.Op(agent.OpUnlockWrapped, payload)
	return err
}
