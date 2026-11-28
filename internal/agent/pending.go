package agent

import (
	"fmt"

	ssh "golang.org/x/crypto/ssh"
)

// wirePending is one [PendingKey] in an [OpPendingKeys] response.
type wirePending struct {
	Path      string
	Reason    string
	Detail    string
	Comment   string
	PublicKey []byte // empty when unknown
	Deferred  bool
	Rest      []byte `ssh:"rest"`
}

type wireCount struct {
	Count uint32
	Rest  []byte `ssh:"rest"`
}

// EncodePendingKeys builds the [OpPendingKeys] response body.
func EncodePendingKeys(pending []PendingKey) []byte {
	out := ssh.Marshal(wireCount{Count: uint32(len(pending))})
	for _, p := range pending {
		var pub []byte
		if p.PublicKey != nil {
			pub = p.PublicKey.Marshal()
		}
		out = append(out, ssh.Marshal(wirePending{
			Path: p.Path, Reason: p.Reason, Detail: p.Detail, Comment: p.Comment,
			PublicKey: pub, Deferred: p.Deferred,
		})...)
	}
	return out
}

// DecodePendingKeys parses an [OpPendingKeys] response body.
func DecodePendingKeys(data []byte) ([]PendingKey, error) {
	var head wireCount
	if err := ssh.Unmarshal(data, &head); err != nil {
		return nil, fmt.Errorf("agent: pending keys: parse header: %w", err)
	}
	if head.Count > 10000 {
		return nil, fmt.Errorf("agent: pending keys: implausible count %d", head.Count)
	}
	rest := head.Rest
	out := make([]PendingKey, 0, head.Count)
	for i := uint32(0); i < head.Count; i++ {
		var w wirePending
		if err := ssh.Unmarshal(rest, &w); err != nil {
			return nil, fmt.Errorf("agent: pending keys: parse record %d of %d: %w", i+1, head.Count, err)
		}
		rest = w.Rest
		p := PendingKey{Path: w.Path, Reason: w.Reason, Detail: w.Detail, Comment: w.Comment, Deferred: w.Deferred}
		if len(w.PublicKey) > 0 {
			pub, err := ssh.ParsePublicKey(w.PublicKey)
			if err != nil {
				return nil, fmt.Errorf("agent: pending keys: record %d: %w", i+1, err)
			}
			p.PublicKey = pub
		}
		out = append(out, p)
	}
	return out, nil
}

// encodePaths and decodePaths carry the key_paths of an [OpRescanPending]
// request.
func encodePaths(paths []string) []byte {
	out := ssh.Marshal(wireCount{Count: uint32(len(paths))})
	for _, p := range paths {
		out = append(out, ssh.Marshal(struct {
			Path string
			Rest []byte `ssh:"rest"`
		}{Path: p})...)
	}
	return out
}

func decodePaths(data []byte) ([]string, error) {
	var head wireCount
	if err := ssh.Unmarshal(data, &head); err != nil {
		return nil, err
	}
	if head.Count > 10000 {
		return nil, fmt.Errorf("implausible count %d", head.Count)
	}
	rest := head.Rest
	out := make([]string, 0, head.Count)
	for i := uint32(0); i < head.Count; i++ {
		var w struct {
			Path string
			Rest []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(rest, &w); err != nil {
			return nil, err
		}
		rest = w.Rest
		out = append(out, w.Path)
	}
	return out, nil
}

// PendingKeys returns the key files the agent could not load, and why. Only
// a keys-mode sshushd keeps such a list: a vault reports [ErrOpUnknown], and
// an agent sshush does not own [ErrOpUnsupported]. A locked agent reports
// [ErrVaultLocked].
func (s *Session) PendingKeys() ([]PendingKey, error) {
	data, err := s.Op(OpPendingKeys, nil)
	if err != nil {
		return nil, err
	}
	return DecodePendingKeys(data)
}

// RescanPending has the agent work out again which of paths it could not
// load, after a reload changed [agent].key_paths. Keys it already holds are
// left out; the rest are classified as at startup.
func (s *Session) RescanPending(paths []string) error {
	_, err := s.Op(OpRescanPending, encodePaths(paths))
	return err
}
