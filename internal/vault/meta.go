package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/hw"
)

// flushEvery is the least time between two writes of the vault that are only
// for when keys were used.
const flushEvery = 10 * time.Minute

// meta is id's details. since is since when the vault keeps times of use.
func (id Identity) meta(since time.Time) agent.KeyMeta {
	return agent.KeyMeta{
		AddedAt: id.added(), LastUsed: id.LastUsedAt, LastSHA1: id.LastSHA1At, UseSince: since,
		ExpiresOn: id.ExpiresOn, Tags: id.Tags, Notes: id.Notes, Notify: id.Notify,
		RetireOn: id.RetireOn, ReplacedBy: id.ReplacedBy, Hardware: id.Hardware,
	}
}

// setMeta takes over what of m can be changed.
func (id *Identity) setMeta(m agent.KeyMeta) {
	id.ExpiresOn, id.Tags, id.Notes, id.Notify = m.ExpiresOn, m.Tags, m.Notes, m.Notify
	id.RetireOn, id.ReplacedBy = m.RetireOn, m.ReplacedBy
}

// AllMeta is the details of the store's identities, by fingerprint.
func (s *VaultStore) AllMeta() map[string]agent.KeyMeta {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string]agent.KeyMeta{}
	for _, id := range s.identities {
		out[id.Fingerprint] = id.meta(s.useSince)
	}
	return out
}

// SetTrackUse has the agent keep when keys are used, or not.
func (a *VaultAgent) SetTrackUse(on bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.trackUse = on; on {
		a.store.TrackUse()
	}
}

// Flush writes when keys were used to the vault, if that is yet to be done.
func (a *VaultAgent) Flush() error { return a.store.Flush() }

// AllKeyMeta implements [agent.MetaKeeper].
func (a *VaultAgent) AllKeyMeta() (map[string]agent.KeyMeta, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.masterKey == nil {
		return nil, agent.ErrVaultLocked
	}
	all := a.store.AllMeta()
	if !a.trackUse {
		for fp, m := range all {
			m.UseSince = time.Time{}
			all[fp] = m
		}
	}
	return all, nil
}

// EditKeyMeta implements [agent.MetaKeeper].
func (a *VaultAgent) EditKeyMeta(fp string, e agent.KeyMetaEdit) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.masterKey == nil {
		return agent.ErrVaultLocked
	}
	id, ok := a.identity(fp)
	if !ok {
		return agent.ErrIdentityNotFound
	}
	m := id.meta(time.Time{})
	e.Apply(&m)
	id.setMeta(m)
	return a.save(id)
}

// KeyUsed implements [agent.MetaKeeper].
func (a *VaultAgent) KeyUsed(fp string, sha1 bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.trackUse {
		return
	}
	now := time.Now().UTC().Truncate(time.Second)
	a.store.touch(fp, now, sha1)
	if now.Sub(a.flushed) >= flushEvery {
		a.flushed = now
		_ = a.store.Flush() // the next may do better
	}
}

// rotateRequest carries an [agent.OpRotateKey] request.
type rotateRequest struct {
	Old      string `json:"old"`
	PEM      []byte `json:"pem"` // of an unencrypted OpenSSH private key
	RetireOn string `json:"retire_on"`
}

// RotateKey has the vault agent behind s add the private key in pemData in
// place of the identity old: with its autoload, policy, hosts, constraints and
// details. The old one stays, marked to be removed on the date retireOn.
func RotateKey(s *agent.Session, old string, pemData []byte, retireOn string) error {
	payload, err := json.Marshal(rotateRequest{old, pemData, retireOn})
	if err != nil {
		return err
	}
	defer clear(payload)
	_, err = s.Op(agent.OpRotateKey, payload)
	return err
}

func (a *VaultAgent) rotateOp(payload []byte) []byte {
	defer clear(payload)
	var r rotateRequest
	err := json.Unmarshal(payload, &r)
	defer clear(r.PEM)
	if err != nil || r.RetireOn == "" || (agent.KeyMetaEdit{RetireOn: &r.RetireOn}).Check() != nil {
		return agent.EncodeOpResponse(agent.StatusBadRequest, nil)
	}
	return resultFor(a.rotate(r))
}

func (a *VaultAgent) rotate(r rotateRequest) error {
	key, err := addedKeyFromPEM(r.PEM)
	if err != nil {
		return err
	}
	signer, err := hw.NewSigner(key.PrivateKey)
	if err != nil {
		return fmt.Errorf("vault: create signer: %w", err)
	}
	fp := fingerprint(signer.PublicKey())
	plain, err := marshalPrivateKey(key.PrivateKey)
	if err != nil {
		return fmt.Errorf("vault: marshal private key: %w", err)
	}
	defer wipe(plain)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.masterKey == nil {
		return errLocked
	}
	old, ok := a.identity(r.Old)
	if !ok {
		return errKeyNotFound
	}
	if _, stored := a.identity(fp); stored {
		return errors.New("vault: the new key is in the vault already")
	}
	blob, err := encryptBlob(a.masterKey, plain)
	if err != nil {
		return fmt.Errorf("vault: encrypt key blob: %w", err)
	}
	// All of the old one but what is the key's own.
	id := old
	id.Fingerprint, id.PublicKey, id.EncryptedBlob, id.Comment = fp, signer.PublicKey().Marshal(), blob, key.Comment
	id.Filepath, id.AccessTime, id.Certificates = "", "", nil
	id.Hardware = hardwareOf(key.PrivateKey)
	id.LastUsedAt, id.LastSHA1At = time.Time{}, time.Time{}
	id.ExpiresOn, id.RetireOn, id.ReplacedBy = "", "", ""
	id.Tags, id.Hosts, id.ForwardHosts = slices.Clone(old.Tags), slices.Clone(old.Hosts), slices.Clone(old.ForwardHosts)

	if d := a.sessionDest[r.Old]; d != nil {
		a.sessionDest[fp] = d // before the key is there to be used
	}
	if err := a.store.AddOrReplaceIdentity(id); err != nil {
		return fmt.Errorf("vault: store identity: %w", err)
	}
	was := old
	old.RetireOn, old.ReplacedBy = r.RetireOn, fp
	if err := a.save(old); err != nil {
		// Undone in memory as well, so that it can be tried again.
		a.store.forget(fp)
		_ = a.store.AddOrReplaceIdentity(was)
		delete(a.sessionDest, fp)
		return err
	}
	if !id.Autoload {
		a.loadForSession(fp, 0)
	}
	return nil
}

// forget takes back adding an identity that was not saved.
func (s *VaultStore) forget(fp string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.identities = slices.DeleteFunc(slices.Clone(s.identities), func(id Identity) bool { return id.Fingerprint == fp })
}

// MergeOp has the vault agent behind s merge another copy of its vault, the
// content of its file (see Merge).
func MergeOp(s *agent.Session, data []byte) error {
	_, err := s.Op(agent.OpMergeVault, data)
	return err
}

func (a *VaultAgent) merge(data []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.masterKey == nil {
		return errLocked
	}
	return a.store.MergeFile(data)
}

var _ agent.MetaKeeper = (*VaultAgent)(nil)
