package vault

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/kdf"
	"github.com/ollykeran/sshush/internal/securemem"
	"github.com/ollykeran/sshush/internal/securesign"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// ExtensionQuery is the OpenSSH-defined extension that lists supported extension names.
const ExtensionQuery = "query"

// VaultAgent implements sshagent.ExtendedAgent, storing private keys encrypted
// in a JSON vault. Master key is held in memory when unlocked and wiped on Lock().
type VaultAgent struct {
	store            *VaultStore
	mu               sync.RWMutex
	masterKey        *securemem.Sealed    // nil when locked; destroyed on Lock(), so used only under mu (see setMasterKey)
	unlockedAt       time.Time            // when masterKey was set
	sessionAutoload0 map[string]struct{}  // fingerprints added this run with autoload=0 (visible until restart)
	sessionExpiry    map[string]time.Time // when keys in sessionAutoload0 leave it, for those that do
	defaultLifetime  time.Duration        // how long a key stays in sessionAutoload0; 0 for ever
	sessionUnloaded  map[string]struct{}  // autoload=1 fingerprints hidden this run only (see sessionUnload)

	// sessionDest is what keys are constrained to for this run, over what the
	// identity says.
	sessionDest map[string]*agent.Destinations
	// goneCerts are certificates that went with their key, by blob. ssh-add -d
	// removes the key and then its certificate, which must not fail.
	goneCerts map[string]struct{}
	onExpired func(fp, comment string, cert *ssh.Certificate)

	trackUse bool
	flushed  time.Time // when the vault was last written for that alone
}

// NewVaultAgent returns a VaultAgent that uses the given store. The vault is
// locked (masterKey nil) until Unlock() is called.
func NewVaultAgent(store *VaultStore) *VaultAgent {
	return &VaultAgent{
		store:            store,
		sessionAutoload0: make(map[string]struct{}),
		sessionUnloaded:  make(map[string]struct{}),
		sessionExpiry:    make(map[string]time.Time),
		sessionDest:      make(map[string]*agent.Destinations),
		goneCerts:        make(map[string]struct{}),
		flushed:          time.Now(),
	}
}

// SetDefaultLifetime has keys loaded from now on for this session only, and
// without a lifetime of their own, unloaded after d. They stay in the vault.
func (a *VaultAgent) SetDefaultLifetime(d time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.defaultLifetime = d
}

// loadForSession makes fp usable in this session, for as long as lifetime, or
// with none the default. The caller holds a.mu.
func (a *VaultAgent) loadForSession(fp string, lifetime time.Duration) {
	a.sessionAutoload0[fp] = struct{}{}
	delete(a.sessionExpiry, fp)
	if lifetime <= 0 {
		lifetime = a.defaultLifetime
	}
	if lifetime > 0 {
		a.sessionExpiry[fp] = time.Now().Add(lifetime)
	}
}

// purgeExpired removes identities whose lifetime has elapsed, and certificates
// that are no longer valid, mirroring the
// x/crypto keyring's lazy drop on List/Sign. No-op when the vault is locked.
func (a *VaultAgent) purgeExpired() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.masterKey == nil {
		return nil
	}
	// What another PC wrote, where the vault is in a synced folder. If it cannot
	// be had, what is in memory serves as before.
	_ = a.store.Refresh()
	now := time.Now()
	for fp, at := range a.sessionExpiry {
		if now.After(at) {
			delete(a.sessionExpiry, fp)
			delete(a.sessionAutoload0, fp)
		}
	}
	var expired []string
	for _, id := range a.store.AllIdentities() {
		if !id.ExpiresAt.IsZero() && now.After(id.ExpiresAt) {
			expired = append(expired, id.Fingerprint)
		}
	}
	certs, err := a.dropExpiredCerts(now)
	if err != nil {
		return err
	}
	if len(expired) == 0 && !certs {
		return nil
	}
	for _, fp := range expired {
		a.store.RemoveIdentity(fp)
		delete(a.sessionAutoload0, fp)
		delete(a.sessionUnloaded, fp)
		delete(a.sessionDest, fp)
	}
	// A file that is another vault now cannot be written, which is no reason
	// not to serve what is unlocked.
	if err := a.store.Save(); err != nil && !errors.Is(err, ErrOtherVault) && !errors.Is(err, ErrChanged) {
		return fmt.Errorf("vault: save store: %w", err)
	}
	return nil
}

// List returns identities that are autoload=1 or in the session set (added this run with autoload=0).
// When locked (no master key), returns an empty list per SSH agent protocol (locked agents return empty).
func (a *VaultAgent) List() ([]*sshagent.Key, error) {
	if err := a.purgeExpired(); err != nil {
		return nil, err
	}
	a.mu.RLock()
	if a.masterKey == nil {
		a.mu.RUnlock()
		return nil, nil
	}
	sessionFPs := make([]string, 0, len(a.sessionAutoload0))
	for fp := range a.sessionAutoload0 {
		sessionFPs = append(sessionFPs, fp)
	}
	a.mu.RUnlock()
	sessionSet := make(map[string]struct{})
	for _, fp := range sessionFPs {
		sessionSet[fp] = struct{}{}
	}
	a.mu.RLock()
	hiddenSet := make(map[string]struct{}, len(a.sessionUnloaded))
	for fp := range a.sessionUnloaded {
		hiddenSet[fp] = struct{}{}
	}
	a.mu.RUnlock()
	rows, err := a.store.ListIdentitiesForAgent(sessionSet, hiddenSet)
	if err != nil {
		return nil, fmt.Errorf("vault: list identities: %w", err)
	}
	keys := make([]*sshagent.Key, len(rows))
	for i := range rows {
		keys[i] = &sshagent.Key{Blob: rows[i].PublicKey, Comment: rows[i].Comment}
	}
	return keys, nil
}

// listing returns every identity in the vault, loaded in this session or not,
// which is what List cannot say. A locked vault refuses: List answers a locked
// agent with nothing, and this must not be the way around that for whoever can
// reach the socket — a relay, or a host the agent was forwarded to.
func (a *VaultAgent) listing() (Listing, error) {
	if err := a.purgeExpired(); err != nil {
		return Listing{}, err
	}
	a.mu.RLock()
	locked := a.masterKey == nil
	a.mu.RUnlock()
	if locked {
		return Listing{}, errLocked
	}
	identities, err := ListIdentities(a.store)
	if err != nil {
		return Listing{}, fmt.Errorf("vault: list identities: %w", err)
	}
	return Listing{VaultPath: a.store.Path(), Identities: identities, Info: Describe(a.store), HasInfo: true}, nil
}

// CopiesAddedKeys implements agent.KeyCopier: Add keeps a key encrypted, so
// what it was given may be zeroed after.
func (a *VaultAgent) CopiesAddedKeys() bool { return true }

// Add encrypts the private key and adds it to the store with autoload=false,
// and adds the fingerprint to the session set so the key is visible until restart.
// A certificate is kept with the identity of its key.
// Confirm and destination constraints are enforced by the wrapper each connection
// is served through (see [agent.KeyPolicer] and [agent.DestinationKeeper]): the
// first becomes the identity's policy, the second lasts for this run.
// Constraints the vault cannot honor are rejected so clients are never silently
// mis-served (OpenSSH reply rule).
func (a *VaultAgent) Add(key sshagent.AddedKey) error {
	dest, err := agent.DestinationsOf(key.ConstraintExtensions)
	if err != nil {
		return err
	}
	return a.addKey(key, dest, false, "")
}

// addKeyWithAutoload adds the key with the given autoload.
// When autoload is false, the fingerprint is added to sessionAutoload0 so the key is visible until restart.
// A nonzero LifetimeSecs on key is honored: the identity expires and is lazily dropped.
func (a *VaultAgent) addKeyWithAutoload(key sshagent.AddedKey, autoload bool, keyFilepath string) error {
	return a.addKey(key, nil, autoload, keyFilepath)
}

// addKey is addKeyWithAutoload with what the key is constrained to for this
// run, or nil to leave that as it is.
func (a *VaultAgent) addKey(key sshagent.AddedKey, dest *agent.Destinations, autoload bool, keyFilepath string) error {
	k, err := newKeyOf(key.PrivateKey, key.Comment)
	if err != nil {
		return err
	}
	defer k.free()
	return a.addNew(k, key, dest, autoload, keyFilepath)
}

// addNew adds k, with the certificate and constraints of key, whose private
// key it does not use.
func (a *VaultAgent) addNew(k newKey, key sshagent.AddedKey, dest *agent.Destinations, autoload bool, keyFilepath string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	pub := k.pub
	pubBlob := pub.Marshal()
	fp := fingerprint(pub)
	if a.masterKey == nil {
		return errLocked
	}
	if key.Certificate != nil {
		if err := agent.CheckCertificate(key.Certificate, pub); err != nil {
			return err
		}
	}
	plain, hardware, err := a.encodedFor(k, fp)
	if err != nil {
		return err
	}
	encrypted, err := a.encrypt(plain)
	wipe(plain)
	if err != nil {
		return fmt.Errorf("vault: encrypt key blob: %w", err)
	}
	id := Identity{
		Fingerprint:   fp,
		PublicKey:     pubBlob,
		EncryptedBlob: encrypted,
		Comment:       k.comment,
		Filepath:      keyFilepath,
		Autoload:      autoload,
		Hardware:      hardware,
	}
	// Adding a key again never takes away what must be asked before its use.
	old, stored := a.identity(fp)
	if stored {
		id.Confirm, id.ForwardPolicy, id.ForwardHosts = old.Confirm, old.ForwardPolicy, old.ForwardHosts
		id.Certificates, id.Destinations = old.Certificates, old.Destinations
		id.Hosts = old.Hosts
		id.setMeta(old.meta(time.Time{}))
	}
	if dest != nil {
		a.sessionDest[fp] = dest // before the key is there to be used
	}
	id.Confirm = id.Confirm || key.ConfirmBeforeUse
	lifetime := time.Duration(key.LifetimeSecs) * time.Second
	// A key the vault was keeping is not deleted when a lifetime given to it
	// later ends, only unloaded.
	if key.LifetimeSecs > 0 && !(stored && old.ExpiresAt.IsZero()) {
		id.ExpiresAt = time.Now().UTC().Add(time.Duration(key.LifetimeSecs) * time.Second)
	}
	if key.Certificate != nil {
		if stored {
			// A certificate for a key the vault has leaves the key as it is.
			id.Autoload, id.Filepath, id.Comment = old.Autoload, old.Filepath, old.Comment
			if old.ExpiresAt.IsZero() || id.ExpiresAt.Before(old.ExpiresAt) && !id.ExpiresAt.IsZero() {
				id.ExpiresAt = old.ExpiresAt
			}
			if autoload = old.Autoload; autoload {
				delete(a.sessionUnloaded, fp)
			}
		}
		id.Certificates = withCertificate(id.Certificates, key.Certificate, lifetime)
	}
	if err := a.store.AddOrReplaceIdentity(id); err != nil {
		return fmt.Errorf("vault: store identity: %w", err)
	}
	if err := a.store.Save(); err != nil {
		return fmt.Errorf("vault: save store: %w", err)
	}
	delete(a.sessionExpiry, fp)
	if !autoload {
		a.loadForSession(fp, lifetime)
	}
	return nil
}

// Remove deletes the identity with the given public key, or for a certificate
// only that. Fails if the key is not
// present (OpenSSH reply rule).
func (a *VaultAgent) Remove(key ssh.PublicKey) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.masterKey == nil {
		return errLocked
	}
	if cert := agent.CertOf(key); cert != nil {
		return a.removeCertificate(cert)
	}
	fp := fingerprint(key)
	if id, ok := a.identity(fp); ok {
		a.certsGone(id)
	}
	removed := a.store.RemoveIdentity(fp)
	delete(a.sessionAutoload0, fp)
	delete(a.sessionUnloaded, fp)
	delete(a.sessionDest, fp)
	if !removed {
		return errKeyNotFound
	}
	if err := a.store.Save(); err != nil {
		return fmt.Errorf("vault: save store: %w", err)
	}
	return nil
}

// RemoveAll deletes all identities.
func (a *VaultAgent) RemoveAll() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.masterKey == nil {
		return errLocked
	}
	a.store.RemoveAllIdentities()
	a.sessionDest = make(map[string]*agent.Destinations)
	a.goneCerts = make(map[string]struct{})
	a.sessionAutoload0 = make(map[string]struct{})
	a.sessionUnloaded = make(map[string]struct{})
	if err := a.store.Save(); err != nil {
		return fmt.Errorf("vault: save store: %w", err)
	}
	return nil
}

// Lock wipes the master key from memory; Sign will fail until Unlock.
// Fails if the vault is already locked (OpenSSH reply rule).
func (a *VaultAgent) Lock(passphrase []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.masterKey == nil {
		return errAgentLocked
	}
	a.setMasterKey(nil)
	_ = a.store.Flush() // when keys were used can wait for the next time
	return nil
}

// UnlockWithRecovery restores the master key using the recovery phrase and marks the vault unlocked.
// The phrase's whitespace is collapsed first, as typed phrases' are.
func (a *VaultAgent) UnlockWithRecovery(mnemonic []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.adopt()
	meta := a.store.GetMetadata()
	if meta == nil || len(meta.RecoverySalt) == 0 || len(meta.WrappedMasterKey) == 0 {
		// The vault was created with --no-recovery, so no phrase can ever work.
		// Legacy callers still see a generic failure; sshush-op reports the reason.
		return errNoRecovery
	}
	phrase := normalizeMnemonic(mnemonic)
	defer securemem.Free(phrase)
	recoveryKey := kdf.DeriveKey(phrase, meta.RecoverySalt)
	defer wipe(recoveryKey)
	masterKey, err := decryptBlob(recoveryKey, meta.WrappedMasterKey)
	if err != nil {
		// Failing to unwrap means the phrase derived the wrong key, which is
		// the only thing a caller can act on. Unlock treats a failed canary
		// decrypt the same way, and saying more would describe the vault file
		// to whoever is guessing at phrases.
		return errWrongPassphrase
	}
	a.setMasterKey(masterKey)
	return nil
}

// Unlock derives the master key from passphrase and verifies the canary.
// Fails if the vault is already unlocked (OpenSSH reply rule).
func (a *VaultAgent) Unlock(passphrase []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.masterKey != nil {
		return errAgentNotLocked
	}
	a.adopt()
	masterKey, err := masterKeyFromPassphrase(a.store.GetMetadata(), passphrase)
	if err != nil {
		return err
	}
	a.setMasterKey(masterKey)
	return nil
}

// adopt takes what has become of the file while the vault was locked. If it
// cannot be had, what is in memory is unlocked. The caller holds a.mu.
func (a *VaultAgent) adopt() {
	if a.masterKey == nil {
		_ = a.store.Adopt()
	}
}

// sign signs data with key's private key, which only keys that are listed
// (autoload=true or in session set) may do. The key is decrypted into secure
// memory and signed with by securesign.Sign, which leaves nothing of it in
// memory. One in hardware is signed with after the lock is released: it
// waits for the user, and counts for nothing if the vault was locked
// meanwhile.
func (a *VaultAgent) sign(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	if err := a.purgeExpired(); err != nil {
		return nil, err
	}
	sig, hwSigner, err := a.signSoftware(key, data, flags)
	if err != nil || hwSigner == nil {
		return sig, err
	}
	sig, err = agent.SignWithSigner(hwSigner, data, flags)
	if err == nil && a.Locked() {
		return nil, errLocked
	}
	return sig, err
}

// signSoftware is sign under the lock: the signature, or for a key in
// hardware its signer.
func (a *VaultAgent) signSoftware(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (sig *ssh.Signature, hwSigner ssh.Signer, err error) {
	// Held until the key is decrypted: locking destroys the master key.
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.masterKey == nil {
		return nil, nil, errLocked
	}
	fp := fingerprint(key)
	encrypted, autoload, found := a.store.GetIdentity(fp)
	_, inSession := a.sessionAutoload0[fp]
	if !found {
		return nil, nil, errKeyNotFound
	}
	if !autoload && !inSession {
		return nil, nil, errKeyNotFound
	}
	// A certificate's signatures are its key's, but it must be one of ours.
	base := agent.BaseKey(key)
	if cert := agent.CertOf(key); cert != nil && !a.hasCertificate(fp, cert) {
		return nil, nil, errKeyNotFound
	}
	plain, err := a.decryptSecure(encrypted)
	if err != nil {
		return nil, nil, fmt.Errorf("vault: decrypt key for signing: %w", err)
	}
	defer securemem.Free(plain)
	if k, _, ok, err := hw.Parse(plain, nil); ok {
		if err != nil {
			return nil, nil, fmt.Errorf("vault: %w", err)
		}
		signer, err := hw.NewSigner(k)
		if err != nil {
			return nil, nil, fmt.Errorf("vault: create signer: %w", err)
		}
		return nil, signer, nil
	}
	algorithm := ""
	switch flags {
	case 0:
	case sshagent.SignatureFlagRsaSha256:
		algorithm = ssh.KeyAlgoRSASHA256
	case sshagent.SignatureFlagRsaSha512:
		algorithm = ssh.KeyAlgoRSASHA512
	default:
		return nil, nil, fmt.Errorf("agent: unsupported signature flags: %d", flags)
	}
	sig, err = securesign.Sign(base, plain, data, algorithm)
	return sig, nil, err
}

// Sign signs data with key: see sign.
func (a *VaultAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.sign(key, data, 0)
}

// Signers is not supported: we do not keep decrypted keys in memory.
func (a *VaultAgent) Signers() ([]ssh.Signer, error) {
	return nil, errNotImplemented
}

// SignWithFlags implements ExtendedAgent, mirroring the OpenSSH / x/crypto
// keyring: flags == 0 signs with the default algorithm; rsa-sha2-256/512 use
// SignWithAlgorithm; any other flags are unsupported.
func (a *VaultAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	return a.sign(key, data, flags)
}

// sessionLoad marks a non-autoload identity as visible in this session (until daemon restart).
func (a *VaultAgent) sessionLoad(fp string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.masterKey == nil {
		return errLocked
	}
	_, autoload, found := a.store.GetIdentity(fp)
	if !found {
		return errKeyNotFound
	}
	delete(a.sessionUnloaded, fp)
	if autoload {
		return nil
	}
	a.loadForSession(fp, 0)
	return nil
}

// sessionUnload hides an identity from List()/Sign() for this session only, without
// touching its persisted autoload flag or deleting it from the vault. This is the
// reverse of sessionLoad for the common case: an autoload=1 identity that the TUI's
// Agent tab "removes" from the running agent should disappear from the session (LOADED
// becomes "no" in the Vault tab) but remain in the vault for the next unlock/restart.
// A later sessionLoad call for the same fingerprint clears this and makes it visible
// again immediately.
func (a *VaultAgent) sessionUnload(fp string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.masterKey == nil {
		return errLocked
	}
	_, _, found := a.store.GetIdentity(fp)
	if !found {
		return errKeyNotFound
	}
	delete(a.sessionAutoload0, fp)
	a.sessionUnloaded[fp] = struct{}{}
	return nil
}

// setIdentityAutoload persists Autoload for an identity; clears sessionAutoload0 when enabling autoload.
func (a *VaultAgent) setIdentityAutoload(fp string, on bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.masterKey == nil {
		return errLocked
	}
	ids := a.store.AllIdentities()
	var id Identity
	ok := false
	for i := range ids {
		if ids[i].Fingerprint == fp {
			id = ids[i]
			ok = true
			break
		}
	}
	if !ok {
		return errKeyNotFound
	}
	if id.Autoload == on {
		return nil
	}
	id.Autoload = on
	if err := a.store.AddOrReplaceIdentity(id); err != nil {
		return fmt.Errorf("vault: store identity: %w", err)
	}
	if err := a.store.Save(); err != nil {
		return fmt.Errorf("vault: save store: %w", err)
	}
	if on {
		delete(a.sessionAutoload0, fp)
	}
	delete(a.sessionUnloaded, fp)
	return nil
}

// setIdentityComment persists a new Comment for an identity without touching key material.
// An empty comment is stored as "".
func (a *VaultAgent) setIdentityComment(fp, comment string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.masterKey == nil {
		return errLocked
	}
	ids := a.store.AllIdentities()
	var id Identity
	ok := false
	for i := range ids {
		if ids[i].Fingerprint == fp {
			id = ids[i]
			ok = true
			break
		}
	}
	if !ok {
		return errKeyNotFound
	}
	if id.Comment == comment {
		return nil
	}
	id.Comment = comment
	if err := a.store.AddOrReplaceIdentity(id); err != nil {
		return fmt.Errorf("vault: store identity: %w", err)
	}
	if err := a.store.Save(); err != nil {
		return fmt.Errorf("vault: save store: %w", err)
	}
	return nil
}

// Extension implements ExtendedAgent. Every sshush operation travels through
// [agent.ExtensionOp]; see op.go. The OpenSSH "query" extension is also served,
// so a client can discover that.
func (a *VaultAgent) Extension(extensionType string, contents []byte) ([]byte, error) {
	if extensionType == ExtensionQuery {
		// OpenSSH's ssh-agent returns one SSH string per extension name.
		names := []string{ExtensionQuery, agent.ExtensionOp, agent.ExtensionSessionBind}
		var buf bytes.Buffer
		for _, name := range names {
			buf.Write(ssh.Marshal(struct{ Name string }{Name: name}))
		}
		return buf.Bytes(), nil
	}
	if extensionType == agent.ExtensionOp {
		// Never returns an error: a failed op answers with protocol-level success
		// and carries its reason in the body. See op.go.
		return a.handleOp(contents), nil
	}
	return nil, sshagent.ErrExtensionUnsupported
}

// Ensure VaultAgent implements both interfaces at compile time.
var (
	_ sshagent.Agent         = (*VaultAgent)(nil)
	_ sshagent.ExtendedAgent = (*VaultAgent)(nil)
)
