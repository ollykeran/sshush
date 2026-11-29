package vault

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/secfile"
)

// VaultFileVersion is the current vault JSON format version for future migrations.
const VaultFileVersion = 1

// VaultFile is the on-disk representation: version, metadata, and identities.
// Blobs are stored as base64 in JSON (encoding/json marshals []byte as base64).
type VaultFile struct {
	Version    int            `json:"version"`
	Metadata   *VaultMetadata `json:"metadata,omitempty"`
	Identities []Identity     `json:"identities"`
	// Removed says which identities were removed, so that a copy of the vault
	// that still has them does not bring them back (see Merge).
	Removed []Tombstone `json:"removed,omitempty"`
	// UseSince is since when the identities' times of use are kept.
	UseSince time.Time `json:"use_since,omitzero"`
}

// Tombstone is an identity that was removed.
type Tombstone struct {
	Fingerprint string    `json:"fingerprint"`
	RemovedAt   time.Time `json:"removed_at"`
}

// VaultMetadata holds salt, canary, and optional recovery fields. All blobs are base64 in JSON.
type VaultMetadata struct {
	Salt             []byte `json:"salt"`
	Canary           []byte `json:"canary"`
	RecoverySalt     []byte `json:"recovery_salt,omitempty"`
	WrappedMasterKey []byte `json:"wrapped_master_key,omitempty"`
	CreatedAt        string `json:"created_at,omitempty"`
	// RecoveryAt is when the recovery phrase was last changed.
	RecoveryAt time.Time `json:"recovery_at,omitzero"`
}

// Identity is one vault identity: fingerprint, public key, encrypted private key blob, and metadata.
type Identity struct {
	Fingerprint   string `json:"fingerprint"`
	PublicKey     []byte `json:"public_key"`
	EncryptedBlob []byte `json:"encrypted_blob"`
	Comment       string `json:"comment,omitempty"`
	Filepath      string `json:"filepath,omitempty"`
	AccessTime    string `json:"access_time,omitempty"`
	AddedAt       string `json:"added_at,omitempty"`
	Autoload      bool   `json:"autoload"`
	// Hardware says what device the key is in, nil for none. EncryptedBlob then
	// has no private key but how to have the device sign.
	Hardware  *hw.Info  `json:"hardware,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	// What must be asked before the key is used; see agent.KeyPolicy.
	Confirm       bool     `json:"confirm,omitempty"`
	ForwardPolicy string   `json:"forward_policy,omitempty"`
	ForwardHosts  []string `json:"forward_hosts,omitempty"`
	// Hosts are those the key is offered to, none for all; see agent.KeyHosts.
	Hosts []string `json:"hosts,omitempty"`
	// Certificates are those for the key, oldest first.
	Certificates []Certificate `json:"certificates,omitempty"`
	// Destinations is where the key may be used, for one whose constraint was
	// asked to be kept; see agent.Destinations.
	Destinations []byte `json:"destinations,omitempty"`
	// ModifiedAt is when anything but the times of use last changed: of two
	// copies of an identity the later one counts.
	ModifiedAt time.Time `json:"modified_at,omitzero"`
	// The rest is as [agent.KeyMeta] has it.
	LastUsedAt time.Time `json:"last_used_at,omitzero"`
	LastSHA1At time.Time `json:"last_sha1_at,omitzero"`
	ExpiresOn  string    `json:"expires_on,omitempty"`
	Tags       []string  `json:"tags,omitempty"`
	Notes      string    `json:"notes,omitempty"`
	Notify     bool      `json:"notify,omitempty"`
	RetireOn   string    `json:"retire_on,omitempty"`
	ReplacedBy string    `json:"replaced_by,omitempty"`
}

// Certificate is one of an identity's certificates.
type Certificate struct {
	Blob []byte `json:"blob"` // wire format
	// ExpiresAt is when it goes, if that was asked for; it goes when it is no
	// longer valid either way.
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// VaultStore holds the vault path, in-memory metadata and identities, and a mutex.
// Call Open to load or create; call Save after any mutation.
type VaultStore struct {
	path       string
	metadata   *VaultMetadata
	identities []Identity
	removed    []Tombstone
	useSince   time.Time
	unsaved    bool // there are times of use that are not in the file
	seen       fileState
	mu         sync.RWMutex
}

// Open reads the vault at path, or creates an empty store if the file does not exist.
// Creates the parent directory, private to the current user. If file is missing, the store is ready for Init.
// Caller does not need to close the store; no persistent connection is held.
func Open(path string) (*VaultStore, error) {
	dir := filepath.Dir(path)
	if err := secfile.MkdirAll(dir); err != nil {
		return nil, fmt.Errorf("vault: create directory %s: %w", dir, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &VaultStore{
				path:       path,
				metadata:   nil,
				identities: []Identity{},
			}, nil
		}
		return nil, fmt.Errorf("vault: read %s: %w", path, err)
	}
	f, err := parseVaultFile(data)
	if err != nil {
		return nil, fmt.Errorf("vault: parse %s: %w", path, err)
	}
	s := &VaultStore{path: path}
	s.take(f)
	s.seen = stateOf(path, data)
	return s, nil
}

// Path returns the vault file this store reads and writes.
func (s *VaultStore) Path() string { return s.path }

// GetMetadata returns a copy of the vault metadata, or nil if not initialized.
func (s *VaultStore) GetMetadata() *VaultMetadata {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.metadata == nil {
		return nil
	}
	// Return a copy so callers cannot mutate store state.
	m := *s.metadata
	m.Salt = append([]byte(nil), m.Salt...)
	m.Canary = append([]byte(nil), m.Canary...)
	if len(m.RecoverySalt) > 0 {
		m.RecoverySalt = append([]byte(nil), m.RecoverySalt...)
	}
	if len(m.WrappedMasterKey) > 0 {
		m.WrappedMasterKey = append([]byte(nil), m.WrappedMasterKey...)
	}
	return &m
}

// SetMetadata sets the vault metadata and does not Save; caller must call Save() after Init or EnableRecovery.
func (s *VaultStore) SetMetadata(m *VaultMetadata) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.metadata = m
}

// ListIdentitiesForAgent returns identities that have autoload true (and are not
// session-hidden via hiddenSet) or whose fingerprint is in sessionSet.
// Returns public_key and comment only (for List() response).
func (s *VaultStore) ListIdentitiesForAgent(sessionSet, hiddenSet map[string]struct{}) ([]identityRow, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []identityRow
	for _, id := range s.identities {
		if id.Autoload {
			if _, hidden := hiddenSet[id.Fingerprint]; hidden {
				continue
			}
			out = append(out, id.rows()...)
			continue
		}
		if _, ok := sessionSet[id.Fingerprint]; ok {
			out = append(out, id.rows()...)
		}
	}
	return out, nil
}

// rows is what the agent lists for id: the key, then its certificates.
func (id Identity) rows() []identityRow {
	out := []identityRow{{id.PublicKey, id.Comment}}
	for _, c := range id.Certificates {
		out = append(out, identityRow{c.Blob, id.Comment})
	}
	return out
}

type identityRow struct {
	PublicKey []byte
	Comment   string
}

// GetIdentity returns the encrypted blob and autoload for the given fingerprint, or false if not found.
func (s *VaultStore) GetIdentity(fingerprint string) (encryptedBlob []byte, autoload bool, found bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := range s.identities {
		if s.identities[i].Fingerprint == fingerprint {
			return append([]byte(nil), s.identities[i].EncryptedBlob...), s.identities[i].Autoload, true
		}
	}
	return nil, false, false
}

// AddOrReplaceIdentity adds or updates an identity. Call Save() after. When it
// was added, changed and used are the store's to say.
func (s *VaultStore) AddOrReplaceIdentity(id Identity) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for i, old := range s.identities {
		if old.Fingerprint == id.Fingerprint {
			id.AddedAt, id.LastUsedAt, id.LastSHA1At = old.AddedAt, old.LastUsedAt, old.LastSHA1At
			id.ModifiedAt = after(now, old.ModifiedAt)
			s.identities[i] = id
			return nil
		}
	}
	for _, t := range s.removed {
		if t.Fingerprint == id.Fingerprint {
			now = after(now, t.RemovedAt)
		}
	}
	id.AddedAt, id.ModifiedAt = now.Format(time.RFC3339Nano), now
	s.identities = append(s.identities, id)
	return nil
}

// after is now, or where the clock has not passed t the moment after that.
func after(now, t time.Time) time.Time {
	if !now.After(t) {
		return t.Add(1)
	}
	return now
}

// RemoveIdentity removes the identity with the given fingerprint. Call Save() after.
// Returns true if an identity was removed, false if none matched.
func (s *VaultStore) RemoveIdentity(fingerprint string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.IndexFunc(s.identities, func(id Identity) bool { return id.Fingerprint == fingerprint })
	if i < 0 {
		return false
	}
	s.bury(s.identities[i])
	s.identities = slices.Delete(slices.Clone(s.identities), i, i+1)
	return true
}

// bury notes that id is removed. The caller holds s.mu.
func (s *VaultStore) bury(id Identity) {
	others := slices.DeleteFunc(slices.Clone(s.removed), func(t Tombstone) bool { return t.Fingerprint == id.Fingerprint })
	s.removed = append(others, Tombstone{id.Fingerprint, after(time.Now().UTC(), id.added())})
}

// RemoveAllIdentities removes all identities. Call Save() after.
func (s *VaultStore) RemoveAllIdentities() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range s.identities {
		s.bury(id)
	}
	s.identities = nil
}

// AllIdentities returns a copy of all identities (for ListIdentities CLI).
func (s *VaultStore) AllIdentities() []Identity {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Identity, len(s.identities))
	for i := range s.identities {
		out[i] = s.identities[i]
		out[i].PublicKey = append([]byte(nil), out[i].PublicKey...)
		out[i].EncryptedBlob = append([]byte(nil), out[i].EncryptedBlob...)
	}
	return out
}

// replace swaps in meta and, unless ids is nil, ids, and saves. If the save
// fails the store goes back to what it held, so memory and the file agree.
func (s *VaultStore) replace(meta *VaultMetadata, ids []Identity) error {
	s.mu.Lock()
	oldMeta, oldIDs := s.metadata, s.identities
	s.metadata = meta
	if ids != nil {
		s.identities = ids
	}
	s.mu.Unlock()
	if err := s.Save(); err != nil {
		s.mu.Lock()
		s.metadata, s.identities = oldMeta, oldIDs
		s.mu.Unlock()
		return err
	}
	return nil
}
