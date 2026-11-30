package vault

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/ollykeran/sshush/internal/secfile"
)

// A vault file may be in a folder that is synced between PCs, and so change
// under the agent that serves it. Before the store writes it looks at the file,
// and merges what is there if that is not what it last read or wrote.

// fileState is the file as the store last read or wrote it.
type fileState struct {
	known bool
	hash  [sha256.Size]byte
	mod   time.Time
	size  int64
}

func stateOf(path string, data []byte) fileState {
	st := fileState{known: true, hash: sha256.Sum256(data)}
	if fi, err := os.Stat(path); err == nil && fi.Size() == int64(len(data)) {
		st.mod, st.size = fi.ModTime(), fi.Size()
	}
	return st
}

// file is what the store holds. The caller holds s.mu.
func (s *VaultStore) file() VaultFile {
	return VaultFile{
		Version:    VaultFileVersion,
		Metadata:   s.metadata,
		Identities: s.identities,
		Removed:    s.removed,
		UseSince:   s.useSince,
	}
}

func (s *VaultStore) take(f VaultFile) {
	if f.Identities == nil {
		f.Identities = []Identity{}
	}
	s.metadata, s.identities, s.removed, s.useSince = f.Metadata, f.Identities, f.Removed, f.UseSince
}

func parseVaultFile(data []byte) (VaultFile, error) {
	var f VaultFile
	err := json.Unmarshal(data, &f)
	return f, err
}

// ErrChanged reports that the vault file was changed by something else, and
// cannot be read. It is left alone.
var ErrChanged = errors.New("the vault file was changed by another program and cannot be read")

// pull merges the file into the store if it has changed. It reports whether it
// had. The caller holds s.mu.
func (s *VaultStore) pull() (bool, error) {
	fi, err := os.Stat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil // it is written anew
	}
	if err != nil {
		return false, fmt.Errorf("vault: %w", err)
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return false, fmt.Errorf("vault: read %s: %w", s.path, err)
	}
	st := fileState{known: true, hash: sha256.Sum256(data), mod: fi.ModTime(), size: fi.Size()}
	if s.seen.known && st.hash == s.seen.hash {
		s.seen = st
		return false, nil
	}
	f, err := parseVaultFile(data)
	if err != nil {
		return false, fmt.Errorf("vault: %s: %w", s.path, ErrChanged)
	}
	if f.Metadata == nil && len(f.Identities) == 0 {
		// Nobody's yet: there is nothing in it that could be lost.
		s.seen = st
		return false, nil
	}
	merged, err := Merge(s.file(), f)
	if err != nil {
		return false, fmt.Errorf("vault: %s: %w", s.path, err)
	}
	s.take(merged)
	s.seen = st
	return true, nil
}

// Save writes the store to its file atomically (.tmp then rename), readable
// only by the current user. If something else has changed the file since, what
// that wrote is merged in first; a file that is another vault now is left
// alone, with an error matching [ErrOtherVault].
func (s *VaultStore) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.pull(); err != nil {
		return err
	}
	return s.write()
}

// write writes the file. The caller holds s.mu.
func (s *VaultStore) write() error {
	data, err := json.MarshalIndent(s.file(), "", "    ")
	if err != nil {
		return fmt.Errorf("vault: marshal JSON: %w", err)
	}
	tmpPath := s.path + ".tmp"
	if err := secfile.WriteFile(tmpPath, data); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("vault: write temp file %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("vault: rename %s to %s: %w", tmpPath, s.path, err)
	}
	s.seen, s.unsaved = stateOf(s.path, data), false
	return nil
}

// Refresh merges the file into the store if something else has changed it, and
// writes the result where the file lacks any of it.
func (s *VaultStore) Refresh() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fi, err := os.Stat(s.path)
	if err != nil || !s.seen.known || fi.Size() == s.seen.size && fi.ModTime().Equal(s.seen.mod) {
		return nil // gone, or as it was
	}
	changed, err := s.pull()
	if err != nil || !changed {
		return err
	}
	data, err := json.MarshalIndent(s.file(), "", "    ")
	if err != nil || sha256.Sum256(data) == s.seen.hash {
		return err
	}
	return s.write()
}

// Adopt is Refresh for a store whose vault is locked: if the file is another
// vault now, under a passphrase changed on another PC, it takes that instead.
func (s *VaultStore) Adopt() error {
	err := s.Refresh()
	if !errors.Is(err, ErrOtherVault) {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := os.ReadFile(s.path)
	if err != nil {
		return fmt.Errorf("vault: read %s: %w", s.path, err)
	}
	f, err := parseVaultFile(data)
	if err != nil || f.Metadata == nil {
		return fmt.Errorf("vault: %s: %w", s.path, ErrChanged)
	}
	s.take(f)
	s.seen, s.unsaved = stateOf(s.path, data), false
	return nil
}

// MergeFile merges another copy of the vault, the content of its file, and
// saves. A vault under another passphrase is refused with [ErrOtherVault].
func (s *VaultStore) MergeFile(data []byte) error {
	f, err := parseVaultFile(data)
	if err != nil || f.Metadata == nil {
		return ErrNotVault
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.pull(); err != nil {
		return err
	}
	old := s.file()
	merged, err := Merge(old, f)
	if err != nil {
		return err
	}
	s.take(merged)
	if err := s.write(); err != nil {
		s.take(old)
		return err
	}
	return nil
}

// TrackUse has the store keep since when it is told of identities' use.
func (s *VaultStore) TrackUse() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.useSince.IsZero() {
		s.useSince, s.unsaved = time.Now().UTC().Truncate(time.Second), true
	}
}

// touch notes that an identity was used. It is not written until Flush, or
// until something else is.
func (s *VaultStore) touch(fp string, at time.Time, sha1 bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.identities {
		if s.identities[i].Fingerprint != fp {
			continue
		}
		s.identities[i].LastUsedAt, s.unsaved = at, true
		if sha1 {
			s.identities[i].LastSHA1At = at
		}
	}
}

// Flush writes the times of use that are not in the file, if there are any.
func (s *VaultStore) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unsaved || s.metadata == nil {
		return nil
	}
	if _, err := os.Stat(s.path); err != nil {
		return err // not worth making the file for
	}
	if _, err := s.pull(); err != nil {
		return err
	}
	return s.write()
}
