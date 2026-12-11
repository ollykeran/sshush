package agent

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/kdf"
	"github.com/ollykeran/sshush/internal/securemem"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// KDF locked-agent errors mirror golang.org/x/crypto/ssh/agent keyring strings.
var (
	errKDFAgentLocked              = errors.New("agent: locked")
	errKDFAgentNotLocked           = errors.New("agent: not locked")
	errKDFAgentIncorrectPassphrase = errors.New("agent: incorrect passphrase")
)

// ErrKeyNeedsPassphrase is the sign error for a deferred key (see
// [EncryptedDeferred]) whose passphrase nobody has given yet.
var ErrKeyNeedsPassphrase = errors.New("agent: key needs its passphrase")

// DeferredUnlocker is asked for the private key of a deferred key on its
// first use. It returns the decrypted key, or an error when it cannot get
// one (nobody to ask, the user declined).
type DeferredUnlocker func(PendingKey) (any, error)

// KDFLockedKeyring wraps a plain ExtendedAgent and enforces lock/unlock using an Argon2id-derived
// verifier (salt + derived key material in memory only). The inner keyring is never Lock/Unlock'd;
// signing and listing are blocked at this layer when locked.
//
// It also keeps the keys-mode agent's pending keys: the files in
// [agent].key_paths it could not load (see [PendingKey]). A deferred one is
// listed as if loaded, and decrypted on first use with the [DeferredUnlocker].
// Adding a key, the plain way ssh-add does, takes it off the list.
type KDFLockedKeyring struct {
	mu    sync.Mutex
	inner sshagent.ExtendedAgent

	locked     bool
	salt       []byte
	derivedKey *securemem.Sealed // 32-byte kdf.DeriveKey output

	pending  []PendingKey
	mode     string // an Encrypted constant, for rescans
	unlocker DeferredUnlocker
	log      io.Writer

	policies map[string]KeyPolicy // by fingerprint
	lifetime time.Duration        // of a key added without one; 0 for ever

	// dests is what keys are constrained to, by fingerprint. Like policies, a
	// constraint outlives the key's removal, and is replaced only by another:
	// RemoveAll and a restart are what lift it.
	dests map[string]*Destinations
	// certs are those attached to keys (see [CertificateSetter]), which the
	// inner agent knows nothing of.
	certs     []*ssh.Certificate
	onExpired func(fp, comment string, cert *ssh.Certificate)
}

// OnCertExpired implements [ExpiryNotifier].
func (k *KDFLockedKeyring) OnCertExpired(f func(fp, comment string, cert *ssh.Certificate)) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.onExpired = f
}

// purgeExpired drops the certificates that have expired. The caller holds
// k.mu.
func (k *KDFLockedKeyring) purgeExpired() {
	now := time.Now()
	list, _ := k.inner.List()
	dropped := func(cert *ssh.Certificate, comment string) {
		k.logf("certificate %q has expired and was dropped", cert.KeyId)
		if k.onExpired != nil {
			k.onExpired(KeyFingerprint(cert), comment, cert)
		}
	}
	for _, key := range list {
		if cert := CertOf(key); cert != nil && CertExpired(cert, now) && k.inner.Remove(key) == nil {
			dropped(cert, key.Comment)
		}
	}
	k.certs = slices.DeleteFunc(k.certs, func(cert *ssh.Certificate) bool {
		if !CertExpired(cert, now) {
			return false
		}
		comment := ""
		for _, key := range list {
			if KeyFingerprint(key) == KeyFingerprint(cert) {
				comment = key.Comment
			}
		}
		dropped(cert, comment)
		return true
	})
}

// SetCertificate implements [CertificateSetter]. The certificate lasts until
// the agent stops.
func (k *KDFLockedKeyring) SetCertificate(cert *ssh.Certificate) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.locked {
		return ErrVaultLocked
	}
	list, err := k.list()
	if err != nil {
		return err
	}
	base := cert.Key.Marshal()
	if !slices.ContainsFunc(list, func(key *sshagent.Key) bool { return bytes.Equal(key.Blob, base) }) {
		return ErrIdentityNotFound
	}
	for _, key := range list {
		if old := CertOf(key); old != nil && SameIssue(old, cert) {
			_ = k.inner.Remove(key) // not there when it was attached
		}
	}
	k.certs = slices.DeleteFunc(k.certs, func(old *ssh.Certificate) bool { return SameIssue(old, cert) })
	k.certs = append(k.certs, cert)
	return nil
}

// attached is the index in k.certs of the certificate key is, or -1. The
// caller holds k.mu.
func (k *KDFLockedKeyring) attached(key ssh.PublicKey) int {
	blob := key.Marshal()
	return slices.IndexFunc(k.certs, func(c *ssh.Certificate) bool { return bytes.Equal(c.Marshal(), blob) })
}

// Destinations implements [DestinationKeeper].
func (k *KDFLockedKeyring) Destinations(fp string) *Destinations {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.dests[fp]
}

// AllDestinations implements [DestinationKeeper].
func (k *KDFLockedKeyring) AllDestinations() (map[string]*Destinations, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.locked {
		return nil, ErrVaultLocked
	}
	return maps.Clone(k.dests), nil
}

// PersistDestinations implements [DestinationKeeper]: there is nowhere to.
func (k *KDFLockedKeyring) PersistDestinations(string) error { return ErrOpUnknown }

// SetDefaultLifetime has keys added from now on without a lifetime expire
// after d.
func (k *KDFLockedKeyring) SetDefaultLifetime(d time.Duration) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.lifetime = d
}

// addInner gives key to the inner agent, less its confirm and destination
// constraints, which are kept here for the connection's wrapper to enforce. The
// policy outlives the key's removal: renaming a key is removing it and adding
// it again. The caller holds k.mu.
func (k *KDFLockedKeyring) addInner(key sshagent.AddedKey) error {
	confirm := key.ConfirmBeforeUse
	key.ConfirmBeforeUse = false
	if key.LifetimeSecs == 0 {
		key.LifetimeSecs = LifetimeSecs(k.lifetime)
	}
	dest, err := DestinationsOf(key.ConstraintExtensions)
	if err != nil {
		return err
	}
	key.ConstraintExtensions = nil
	pub, err := publicKeyOf(key.PrivateKey)
	if h, ok := key.PrivateKey.(*hw.Key); ok {
		var signer ssh.Signer
		if signer, err = hw.NewSigner(h); err == nil {
			pub = signer.PublicKey()
		}
	}
	if err != nil {
		return err
	}
	if h, ok := key.PrivateKey.(*hw.Key); ok {
		if err := hw.Available(h.Kind); err != nil {
			return err
		}
	}
	if key.Certificate != nil {
		if err := CheckCertificate(key.Certificate, pub); err != nil {
			return err
		}
	}
	// Before the key is there to be used.
	fp := KeyFingerprint(pub)
	if confirm {
		p := k.policies[fp]
		p.Confirm = true
		k.setPolicy(fp, p)
	}
	if dest != nil {
		if k.dests == nil {
			k.dests = map[string]*Destinations{}
		}
		k.dests[fp] = dest
	}
	return k.inner.Add(key)
}

// setPolicy sets the policy of the key fp. The caller holds k.mu.
func (k *KDFLockedKeyring) setPolicy(fp string, p KeyPolicy) {
	if p.IsZero() {
		delete(k.policies, fp)
		return
	}
	if k.policies == nil {
		k.policies = map[string]KeyPolicy{}
	}
	k.policies[fp] = p
}

// KeyPolicy implements [KeyPolicer].
func (k *KDFLockedKeyring) KeyPolicy(fp string) KeyPolicy {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.policies[fp]
}

// KeyPolicies implements [KeyPolicer].
func (k *KDFLockedKeyring) KeyPolicies() (map[string]KeyPolicy, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.locked {
		return nil, ErrVaultLocked
	}
	out := map[string]KeyPolicy{}
	maps.Copy(out, k.policies)
	return out, nil
}

// SetKeyPolicy implements [KeyPolicer]. The policy lasts until the agent
// stops.
func (k *KDFLockedKeyring) SetKeyPolicy(fp string, p KeyPolicy) error {
	list, err := k.List()
	if err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.locked {
		return ErrVaultLocked
	}
	_, has := k.policies[fp]
	if !has && !slices.ContainsFunc(list, func(key *sshagent.Key) bool { return KeyFingerprint(key) == fp }) {
		return ErrIdentityNotFound
	}
	k.setPolicy(fp, p)
	return nil
}

// LifetimeSecs is d as a key's lifetime constraint, where 0 is none.
func LifetimeSecs(d time.Duration) uint32 {
	if d <= 0 {
		return 0
	}
	return uint32(min(max(d/time.Second, 1), math.MaxUint32))
}

// NewKDFLockedKeyring wraps the given agent (typically *sshagent.Keyring) for keys-only mode.
func NewKDFLockedKeyring(inner sshagent.ExtendedAgent) sshagent.ExtendedAgent {
	return &KDFLockedKeyring{inner: newHWKeyring(inner), mode: EncryptedPrompt}
}

// NewKeysAgent is the keys-mode agent: a [KDFLockedKeyring] holding the keys
// in paths, with the files it could not load as its pending keys. mode is
// [agent].encrypted_keys (an Encrypted constant; "" means prompt). Lines
// about skipped files, and about deferred keys used before they were
// unlocked, go to log.
func NewKeysAgent(paths []string, mode string, log io.Writer) *KDFLockedKeyring {
	return NewKeysAgentWithLifetime(paths, mode, 0, log)
}

// NewKeysAgentWithLifetime is [NewKeysAgent] with the lifetime of keys that
// are given none, those in paths included; 0 is for ever.
func NewKeysAgentWithLifetime(paths []string, mode string, lifetime time.Duration, log io.Writer) *KDFLockedKeyring {
	if mode == "" {
		mode = EncryptedPrompt
	}
	k := &KDFLockedKeyring{inner: newKeyring(), mode: mode, log: log, lifetime: lifetime}
	k.pending = LoadKeysPending(k, paths, mode, log)
	return k
}

// SetDeferredUnlocker sets who is asked for a deferred key's private key on
// its first use. With none, signing with it fails with
// [ErrKeyNeedsPassphrase] and a line in the log.
func (k *KDFLockedKeyring) SetDeferredUnlocker(u DeferredUnlocker) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.unlocker = u
}

// Pending returns a copy of the pending keys.
func (k *KDFLockedKeyring) Pending() []PendingKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]PendingKey(nil), k.pending...)
}

// RescanPending replaces the pending keys with those of paths the agent does
// not hold, classified as at startup. It is how a reload tells the agent of
// a changed key_paths.
func (k *KDFLockedKeyring) RescanPending(paths []string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.locked {
		return errKDFAgentLocked
	}
	held := map[string]bool{}
	if list, err := k.inner.List(); err == nil {
		for _, key := range list {
			held[ssh.FingerprintSHA256(key)] = true
		}
	}
	var pending []PendingKey
	scratch := newKeyring()
	for _, path := range paths {
		got := LoadKeysPending(scratch, []string{path}, k.mode, nil)
		if len(got) == 0 {
			// Readable without a passphrase: the reload adds it itself.
			continue
		}
		if fp := got[0].Fingerprint(); fp != "" && held[fp] {
			continue
		}
		pending = append(pending, got[0])
	}
	_ = scratch.RemoveAll()
	k.pending = pending
	return nil
}

// deferredFor returns the index of the deferred pending key for pub, or -1.
// The caller holds k.mu.
func (k *KDFLockedKeyring) deferredFor(pub ssh.PublicKey) int {
	blob := pub.Marshal()
	for i, p := range k.pending {
		if p.Deferred && p.PublicKey != nil && bytes.Equal(p.PublicKey.Marshal(), blob) {
			return i
		}
	}
	return -1
}

// dropPending takes pub off the pending list. The caller holds k.mu.
func (k *KDFLockedKeyring) dropPending(pub ssh.PublicKey) {
	fp := ssh.FingerprintSHA256(pub)
	out := k.pending[:0]
	for _, p := range k.pending {
		if p.Fingerprint() != fp {
			out = append(out, p)
		}
	}
	k.pending = out
}

// unlockDeferred loads the deferred key i through the unlocker. The caller
// holds k.mu, which is released while the unlocker runs: it may wait for
// the user.
func (k *KDFLockedKeyring) unlockDeferred(i int) error {
	p := k.pending[i]
	u := k.unlocker
	if u == nil {
		k.logf("sign with %s refused: it needs its passphrase; run 'sshush unlock-key %s'", p.Path, p.Name())
		return fmt.Errorf("%w: %s", ErrKeyNeedsPassphrase, p.Name())
	}
	k.mu.Unlock()
	raw, err := u(p)
	k.mu.Lock()
	if err != nil {
		k.logf("sign with %s refused: %v", p.Path, err)
		return fmt.Errorf("%w: %s: %v", ErrKeyNeedsPassphrase, p.Name(), err)
	}
	err = k.addInner(sshagent.AddedKey{PrivateKey: raw, Comment: p.Name()})
	if copiesAddedKeys(k.inner) {
		securemem.WipeKey(raw)
	}
	if err != nil {
		return err
	}
	if cert, err := CertificateBeside(p.Path, p.PublicKey); err != nil {
		k.logf("certificate not loaded: %v", err)
	} else if cert != nil && k.attached(cert) < 0 {
		k.certs = append(k.certs, cert)
	}
	k.dropPending(p.PublicKey)
	return nil
}

func (k *KDFLockedKeyring) logf(format string, args ...any) {
	if k.log != nil {
		fmt.Fprintf(k.log, format+"\n", args...)
	}
}

func (k *KDFLockedKeyring) wipeVerifier() {
	wipeBytes(k.salt)
	k.derivedKey.Destroy()
	k.salt = nil
	k.derivedKey = nil
}

// wipeBytes zeroes b, and frees it if it is from securemem (as kdf.DeriveKey's
// keys are).
func wipeBytes(b []byte) { securemem.Free(b) }

// Lock implements sshagent.Agent. Passphrase is used only to derive and store a verifier; it is not retained.
func (k *KDFLockedKeyring) Lock(passphrase []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.locked {
		return errKDFAgentLocked
	}
	salt, err := kdf.GenerateSalt()
	if err != nil {
		return fmt.Errorf("agent: generate lock salt: %w", err)
	}
	derived := kdf.DeriveKey(passphrase, salt)
	k.salt = append([]byte(nil), salt...)
	k.derivedKey, _ = securemem.Seal(derived) // fails only for an empty one
	k.locked = true
	securemem.Purge() // what signing left in freed memory
	return nil
}

// Unlock implements sshagent.Agent.
func (k *KDFLockedKeyring) Unlock(passphrase []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.locked {
		return errKDFAgentNotLocked
	}
	got := kdf.DeriveKey(passphrase, k.salt)
	ok := false
	_ = k.derivedKey.Open(func(want []byte) error {
		ok = kdf.ConstantTimeCompare(got, want)
		return nil
	})
	wipeBytes(got)
	if !ok {
		return errKDFAgentIncorrectPassphrase
	}
	k.wipeVerifier()
	k.locked = false
	return nil
}

// List implements sshagent.Agent. While locked it returns no keys rather than an
// error, matching the x/crypto keyring's behaviour for a locked agent. Deferred
// keys are listed after the loaded ones.
func (k *KDFLockedKeyring) List() ([]*sshagent.Key, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.locked {
		return nil, nil
	}
	return k.list()
}

// list is List while unlocked. The caller holds k.mu.
func (k *KDFLockedKeyring) list() ([]*sshagent.Key, error) {
	k.purgeExpired()
	list, err := k.inner.List()
	if err != nil {
		return nil, err
	}
	for _, p := range k.pending {
		if p.Deferred && p.PublicKey != nil {
			list = append(list, &sshagent.Key{Format: p.PublicKey.Type(), Blob: p.PublicKey.Marshal(), Comment: p.Name()})
		}
	}
	for _, cert := range k.certs {
		// Only beside its key, which may have been removed since.
		base, blob := cert.Key.Marshal(), cert.Marshal()
		i := slices.IndexFunc(list, func(key *sshagent.Key) bool { return bytes.Equal(key.Blob, base) })
		if i >= 0 && !slices.ContainsFunc(list, func(key *sshagent.Key) bool { return bytes.Equal(key.Blob, blob) }) {
			list = append(list, &sshagent.Key{Format: cert.Type(), Blob: blob, Comment: list[i].Comment})
		}
	}
	return list, nil
}

// Sign implements sshagent.Agent. It fails while the agent is locked.
func (k *KDFLockedKeyring) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return k.SignWithFlags(key, data, 0)
}

// Add implements sshagent.Agent. It fails while the agent is locked. A key
// that was pending is no longer.
func (k *KDFLockedKeyring) Add(key sshagent.AddedKey) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.locked {
		return errKDFAgentLocked
	}
	if err := k.addInner(key); err != nil {
		return err
	}
	if signer, err := hw.NewSigner(key.PrivateKey); err == nil {
		k.dropPending(signer.PublicKey())
	}
	return nil
}

// Remove implements sshagent.Agent. It fails while the agent is locked. A
// deferred key is forgotten until the agent restarts.
func (k *KDFLockedKeyring) Remove(key ssh.PublicKey) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.locked {
		return errKDFAgentLocked
	}
	if i := k.attached(key); i >= 0 {
		k.certs = slices.Delete(k.certs, i, i+1)
		_ = k.inner.Remove(key) // it may be there as well
		return nil
	}
	if k.deferredFor(key) >= 0 {
		k.dropPending(key)
		return nil
	}
	return k.inner.Remove(key)
}

// RemoveAll implements sshagent.Agent. It fails while the agent is locked.
// Deferred keys go too; pending keys that were never listed stay pending.
func (k *KDFLockedKeyring) RemoveAll() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.locked {
		return errKDFAgentLocked
	}
	out := k.pending[:0]
	for _, p := range k.pending {
		if !p.Deferred {
			out = append(out, p)
		}
	}
	k.pending = out
	k.certs, k.dests = nil, nil
	return k.inner.RemoveAll()
}

// Signers implements sshagent.Agent. It fails while the agent is locked.
func (k *KDFLockedKeyring) Signers() ([]ssh.Signer, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.locked {
		return nil, errKDFAgentLocked
	}
	return k.inner.Signers()
}

// SignWithFlags implements sshagent.ExtendedAgent. It fails while the agent is
// locked. A deferred key is decrypted first, through the [DeferredUnlocker].
func (k *KDFLockedKeyring) SignWithFlags(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.locked {
		return nil, errKDFAgentLocked
	}
	k.purgeExpired()
	if i := k.attached(key); i >= 0 {
		key = k.certs[i].Key // a certificate's signatures are its key's
	}
	if i := k.deferredFor(key); i >= 0 {
		if err := k.unlockDeferred(i); err != nil {
			return nil, err
		}
		if k.locked {
			return nil, errKDFAgentLocked
		}
	}
	r, ok := k.inner.(*hwKeyring)
	if !ok {
		return k.inner.SignWithFlags(key, data, flags)
	}
	s := r.signer(key)
	if s == nil {
		return k.inner.SignWithFlags(key, data, flags)
	}
	// It waits for the user, and the rest must not wait with it.
	k.mu.Unlock()
	sig, err := SignWithSigner(s, data, flags)
	k.mu.Lock()
	if err == nil && k.locked {
		return nil, errKDFAgentLocked
	}
	return sig, err
}

// Extension implements sshagent.ExtendedAgent. It answers [ExtensionOp] itself
// and delegates everything else to the inner agent, which for a plain keyring
// reports every extension unsupported.
func (k *KDFLockedKeyring) Extension(extensionType string, contents []byte) ([]byte, error) {
	if extensionType == ExtensionOp {
		// Never returns an error: a failed op answers with protocol-level success
		// and carries its reason in the body.
		return k.handleOp(contents), nil
	}
	return k.inner.Extension(extensionType, contents)
}

// CopiesAddedKeys implements [KeyCopier], as the keyring it holds keys in
// does.
func (k *KDFLockedKeyring) CopiesAddedKeys() bool { return copiesAddedKeys(k.inner) }

var (
	_ KeyCopier         = (*KDFLockedKeyring)(nil)
	_ CertificateSetter = (*KDFLockedKeyring)(nil)
	_ DestinationKeeper = (*KDFLockedKeyring)(nil)
	_ ExpiryNotifier    = (*KDFLockedKeyring)(nil)
)

// handleOp serves the lock, unlock and pending-key operations. A keys-mode
// agent has no vault, so every other op reports itself unsupported.
//
// This is what lets a caller tell "already unlocked" from "wrong passphrase".
// Both reach a plain Unlock as the single string "agent: failure", because
// ServeAgent replaces the keyring's own error with a bare failure byte.
func (k *KDFLockedKeyring) handleOp(contents []byte) []byte {
	op, payload, err := DecodeOpRequest(contents)
	if err != nil {
		return EncodeOpResponse(StatusBadRequest, nil)
	}
	switch op {
	case OpLock:
		return kdfResultFor(k.Lock(payload))
	case OpUnlock:
		return kdfResultFor(k.Unlock(payload))
	case OpPendingKeys:
		k.mu.Lock()
		locked := k.locked
		pending := append([]PendingKey(nil), k.pending...)
		k.mu.Unlock()
		if locked {
			return EncodeOpResponse(StatusLocked, nil)
		}
		return EncodeOpResponse(StatusOK, EncodePendingKeys(pending))
	case OpRescanPending:
		paths, err := decodePaths(payload)
		if err != nil {
			return EncodeOpResponse(StatusBadRequest, nil)
		}
		return kdfResultFor(k.RescanPending(paths))
	default:
		return EncodeOpResponse(StatusUnsupportedOp, nil)
	}
}

// kdfResultFor maps this type's sentinels onto wire statuses.
func kdfResultFor(err error) []byte {
	switch {
	case err == nil:
		return OKResponse()
	case errors.Is(err, errKDFAgentLocked):
		return EncodeOpResponse(StatusLocked, nil)
	case errors.Is(err, errKDFAgentNotLocked):
		return EncodeOpResponse(StatusNotLocked, nil)
	case errors.Is(err, errKDFAgentIncorrectPassphrase):
		return EncodeOpResponse(StatusWrongPassphrase, nil)
	default:
		return EncodeOpResponse(StatusInternal, nil)
	}
}
