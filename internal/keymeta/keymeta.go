// Package keymeta keeps keys' details (see [agent.KeyMeta]) in a file, for an
// agent that serves key files: a vault keeps them itself.
package keymeta

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/secfile"
)

const (
	fileName = "keys-meta.json"
	// saveEvery is the least time between two writes that are only for when
	// keys were used.
	saveEvery = time.Minute
)

// File is where the details are kept for the config in dir.
func File(dir string) string { return filepath.Join(dir, fileName) }

type content struct {
	UseSince time.Time                `json:"use_since,omitzero"`
	Keys     map[string]agent.KeyMeta `json:"keys"`
}

// Store is an [agent.MetaKeeper]. Only the agent has one.
type Store struct {
	path  string
	track bool

	mu      sync.Mutex
	c       content
	unsaved bool
	saved   time.Time
}

// Open reads the file at path, which need not be there. trackUse has the store
// keep when keys are used.
func Open(path string, trackUse bool) (*Store, error) {
	s := &Store{path: path, track: trackUse, saved: time.Now()}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(data, &s.c); err != nil {
			return nil, fmt.Errorf("%s is damaged: %w", path, err)
		}
	}
	if s.c.Keys == nil {
		s.c.Keys = map[string]agent.KeyMeta{}
	}
	if trackUse && s.c.UseSince.IsZero() {
		s.c.UseSince, s.unsaved = time.Now().UTC().Truncate(time.Second), true
	}
	return s, nil
}

// save writes the file. The caller holds s.mu.
func (s *Store) save() error {
	data, err := json.MarshalIndent(s.c, "", "    ")
	if err != nil {
		return err
	}
	if err := secfile.MkdirAll(filepath.Dir(s.path)); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := secfile.WriteFile(tmp, data); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	s.unsaved, s.saved = false, time.Now()
	return nil
}

// Flush writes what is not in the file yet.
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unsaved {
		return nil
	}
	return s.save()
}

// AllKeyMeta implements [agent.MetaKeeper].
func (s *Store) AllKeyMeta() (map[string]agent.KeyMeta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := maps.Clone(s.c.Keys)
	if s.track {
		for fp, m := range out {
			m.UseSince = s.c.UseSince
			out[fp] = m
		}
		// What is said of any key that is not among them.
		out[""] = agent.KeyMeta{UseSince: s.c.UseSince}
	}
	return out, nil
}

// EditKeyMeta implements [agent.MetaKeeper].
func (s *Store) EditKeyMeta(fp string, e agent.KeyMetaEdit) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, had := s.c.Keys[fp]
	m := old
	e.Apply(&m)
	s.c.Keys[fp] = m
	if err := s.save(); err != nil {
		if s.c.Keys[fp] = old; !had {
			delete(s.c.Keys, fp)
		}
		return err
	}
	return nil
}

// KeyUsed implements [agent.MetaKeeper].
func (s *Store) KeyUsed(fp string, sha1 bool) {
	if !s.track {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Truncate(time.Second)
	m := s.c.Keys[fp]
	m.LastUsed = now
	if sha1 {
		m.LastSHA1 = now
	}
	s.c.Keys[fp], s.unsaved = m, true
	if time.Since(s.saved) >= saveEvery {
		_ = s.save() // the next may do better
	}
}

var _ agent.MetaKeeper = (*Store)(nil)
