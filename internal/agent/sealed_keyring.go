package agent

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/ollykeran/sshush/internal/securemem"
	"github.com/ollykeran/sshush/internal/securesign"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// sealedKeyring is x/crypto/ssh/agent's keyring (NewKeyring), with the same
// behaviour and errors, but for how it holds keys: x/crypto's keeps each as
// a signer, parsed onto the heap, where it stays; this one keeps each sealed
// (securemem.Sealed) in the encoding the vault keeps keys in, and signs with
// securesign.Sign. It keeps its own copy of a key added to it, so what was
// added may be zeroed after (see [KeyCopier]).
//
// A key of a kind securesign does not sign with (DSA) is kept as x/crypto's
// keyring would.
type sealedKeyring struct {
	mu   sync.Mutex
	keys []sealedKey

	locked     bool
	passphrase []byte
}

type sealedKey struct {
	pub     ssh.PublicKey     // the key's, or its certificate
	base    ssh.PublicKey     // the key's
	sealed  *securemem.Sealed // the key, as securesign.Encode writes it
	signer  ssh.Signer        // a key that is not sealed
	comment string
	expire  *time.Time
}

func newSealedKeyring() *sealedKeyring { return &sealedKeyring{} }

// CopiesAddedKeys implements [KeyCopier].
func (r *sealedKeyring) CopiesAddedKeys() bool { return true }

var errSealedLocked = errors.New("agent: locked")

func (r *sealedKeyring) RemoveAll() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.locked {
		return errSealedLocked
	}
	for _, k := range r.keys {
		k.sealed.Destroy()
	}
	r.keys = nil
	securemem.Purge() // what signing with them left in freed memory
	return nil
}

// removeLocked removes the keys whose public key is want. The caller holds
// r.mu.
func (r *sealedKeyring) removeLocked(want []byte) error {
	found := false
	for i := 0; i < len(r.keys); {
		if bytes.Equal(r.keys[i].pub.Marshal(), want) {
			found = true
			r.keys[i].sealed.Destroy()
			r.keys[i] = r.keys[len(r.keys)-1]
			r.keys = r.keys[:len(r.keys)-1]
			continue
		}
		i++
	}
	if !found {
		return errors.New("agent: key not found")
	}
	return nil
}

func (r *sealedKeyring) Remove(key ssh.PublicKey) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.locked {
		return errSealedLocked
	}
	defer securemem.Purge() // what signing with it left in freed memory
	return r.removeLocked(key.Marshal())
}

func (r *sealedKeyring) Lock(passphrase []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.locked {
		return errSealedLocked
	}
	r.locked = true
	r.passphrase = bytes.Clone(passphrase)
	return nil
}

func (r *sealedKeyring) Unlock(passphrase []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.locked {
		return errors.New("agent: not locked")
	}
	if subtle.ConstantTimeCompare(passphrase, r.passphrase) != 1 {
		return fmt.Errorf("agent: incorrect passphrase")
	}
	r.locked = false
	clear(r.passphrase)
	r.passphrase = nil
	return nil
}

// expireLocked removes the keys whose lifetime is over. The caller holds r.mu.
func (r *sealedKeyring) expireLocked() {
	now := time.Now()
	for i := 0; i < len(r.keys); {
		if k := r.keys[i]; k.expire != nil && now.After(*k.expire) {
			_ = r.removeLocked(k.pub.Marshal())
			continue
		}
		i++
	}
}

func (r *sealedKeyring) List() ([]*sshagent.Key, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.locked {
		return nil, nil
	}
	r.expireLocked()
	var ids []*sshagent.Key
	for _, k := range r.keys {
		ids = append(ids, &sshagent.Key{Format: k.pub.Type(), Blob: k.pub.Marshal(), Comment: k.comment})
	}
	return ids, nil
}

// Add keeps key.PrivateKey, which may also be a *securesign.Private: a key
// read in secure memory, in the encoding it is kept in.
func (r *sealedKeyring) Add(key sshagent.AddedKey) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.locked {
		return errSealedLocked
	}
	if key.ConfirmBeforeUse {
		return errors.New("agent: confirm before use constraint is not supported")
	}
	if len(key.ConstraintExtensions) > 0 {
		return errors.New("agent: constraint extensions are present but not supported")
	}
	k, err := sealKey(key.PrivateKey)
	if err != nil {
		return err
	}
	k.comment = key.Comment
	if cert := key.Certificate; cert != nil {
		if !bytes.Equal(cert.Key.Marshal(), k.base.Marshal()) {
			k.sealed.Destroy()
			return errors.New("ssh: signer and cert have different public key")
		}
		k.pub = cert
	}
	if key.LifetimeSecs > 0 {
		t := time.Now().Add(time.Duration(key.LifetimeSecs) * time.Second)
		k.expire = &t
	}
	blob := k.pub.Marshal()
	for i, old := range r.keys {
		if bytes.Equal(old.pub.Marshal(), blob) {
			old.sealed.Destroy()
			r.keys[i] = k
			return nil
		}
	}
	r.keys = append(r.keys, k)
	return nil
}

// sealKey is raw, kept.
func sealKey(raw any) (sealedKey, error) {
	if p, ok := raw.(*securesign.Private); ok {
		b := securemem.New(len(p.Encoded)) // Seal takes it over; p is the caller's
		copy(b, p.Encoded)
		sealed, err := securemem.Seal(b)
		if err != nil {
			return sealedKey{}, err
		}
		return sealedKey{pub: p.Public, base: p.Public, sealed: sealed}, nil
	}
	encoded, err := securesign.Encode(raw)
	if errors.Is(err, securesign.ErrUnsupportedKey) {
		signer, err := ssh.NewSignerFromKey(raw)
		if err != nil {
			return sealedKey{}, err
		}
		return sealedKey{pub: signer.PublicKey(), base: signer.PublicKey(), signer: signer}, nil
	}
	if err != nil {
		return sealedKey{}, err
	}
	pub, err := publicKeyOf(raw)
	if err != nil {
		securemem.Free(encoded)
		return sealedKey{}, err
	}
	sealed, err := securemem.Seal(encoded)
	if err != nil {
		return sealedKey{}, err
	}
	return sealedKey{pub: pub, base: pub, sealed: sealed}, nil
}

// publicKeyOf is the public key of a private key, as a crypto.Signer has it.
func publicKeyOf(raw any) (ssh.PublicKey, error) {
	if p, ok := raw.(*securesign.Private); ok {
		return p.Public, nil
	}
	s, ok := raw.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("agent: unsupported key type %T", raw)
	}
	return ssh.NewPublicKey(s.Public())
}

// sign signs with k. The caller holds r.mu, or k is no longer r's.
func (k sealedKey) sign(data []byte, algorithm string) (*ssh.Signature, error) {
	if k.sealed == nil {
		if algorithm == "" {
			return k.signer.Sign(rand.Reader, data)
		}
		as, ok := k.signer.(ssh.AlgorithmSigner)
		if !ok {
			return nil, fmt.Errorf("agent: signature does not support non-default signature algorithm: %T", k.signer)
		}
		return as.SignWithAlgorithm(rand.Reader, data, algorithm)
	}
	var sig *ssh.Signature
	err := k.sealed.Open(func(encoded []byte) error {
		var err error
		sig, err = securesign.Sign(k.base, encoded, data, algorithm)
		return err
	})
	return sig, err
}

func (r *sealedKeyring) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return r.SignWithFlags(key, data, 0)
}

func (r *sealedKeyring) SignWithFlags(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.locked {
		return nil, errSealedLocked
	}
	r.expireLocked()
	var algorithm string
	switch flags {
	case 0:
	case sshagent.SignatureFlagRsaSha256:
		algorithm = ssh.KeyAlgoRSASHA256
	case sshagent.SignatureFlagRsaSha512:
		algorithm = ssh.KeyAlgoRSASHA512
	default:
		return nil, fmt.Errorf("agent: unsupported signature flags: %d", flags)
	}
	wanted := key.Marshal()
	for _, k := range r.keys {
		if bytes.Equal(k.pub.Marshal(), wanted) {
			return k.sign(data, algorithm)
		}
	}
	return nil, errors.New("not found")
}

func (r *sealedKeyring) Signers() ([]ssh.Signer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.locked {
		return nil, errSealedLocked
	}
	r.expireLocked()
	s := make([]ssh.Signer, 0, len(r.keys))
	for _, k := range r.keys {
		s = append(s, sealedSigner{k})
	}
	return s, nil
}

func (r *sealedKeyring) Extension(string, []byte) ([]byte, error) {
	return nil, sshagent.ErrExtensionUnsupported
}

// sealedSigner signs with a key of a sealedKeyring, while it has it.
type sealedSigner struct{ k sealedKey }

func (s sealedSigner) PublicKey() ssh.PublicKey { return s.k.pub }

func (s sealedSigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	return s.k.sign(data, "")
}

func (s sealedSigner) SignWithAlgorithm(_ io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	return s.k.sign(data, algorithm)
}

var _ sshagent.ExtendedAgent = (*sealedKeyring)(nil)
