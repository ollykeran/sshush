package vault

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
)

// ErrOtherVault reports vaults that cannot be merged, being under different
// master keys.
var ErrOtherVault = agent.ErrOtherVault

// ErrNotVault reports a file that is not a vault.
var ErrNotVault = errors.New("vault: the file is not a vault")

// added is when id was added.
func (id Identity) added() time.Time {
	t, _ := time.Parse(time.RFC3339, id.AddedAt)
	return t
}

// SameVault reports whether a and b are copies of one vault, under one
// passphrase.
func SameVault(a, b *VaultMetadata) bool {
	return a != nil && b != nil && len(a.Canary) > 0 && bytes.Equal(a.Canary, b.Canary) && bytes.Equal(a.Salt, b.Salt)
}

// Merge is what two copies of a vault come to: every identity in either, of
// each the copy changed last, less those that were removed since they were
// added. Changing an identity on one PC does not undo its removal on another;
// adding it again does. The order of a and b makes no difference.
//
// Copies under different master keys are refused: neither could decrypt the
// other's identities.
func Merge(a, b VaultFile) (VaultFile, error) {
	if !SameVault(a.Metadata, b.Metadata) {
		return VaultFile{}, ErrOtherVault
	}
	meta := later(*a.Metadata, *b.Metadata, func(m VaultMetadata) time.Time { return m.RecoveryAt })
	out := VaultFile{Version: max(a.Version, b.Version), Metadata: &meta, UseSince: earliest(a.UseSince, b.UseSince)}

	removed := map[string]time.Time{}
	for _, t := range slices.Concat(a.Removed, b.Removed) {
		if t.RemovedAt.After(removed[t.Fingerprint]) {
			removed[t.Fingerprint] = t.RemovedAt
		}
	}
	gone := func(id Identity) bool {
		at, ok := removed[id.Fingerprint]
		return ok && !id.added().After(at)
	}
	ids := map[string]Identity{}
	for _, id := range slices.Concat(a.Identities, b.Identities) {
		// Added again since it was removed, it is another: what the first was
		// changed to does not count, however late.
		if gone(id) {
			continue
		}
		if other, ok := ids[id.Fingerprint]; ok {
			used, sha1 := latest(id.LastUsedAt, other.LastUsedAt), latest(id.LastSHA1At, other.LastSHA1At)
			id.LastUsedAt, id.LastSHA1At = used, sha1
			other.LastUsedAt, other.LastSHA1At = used, sha1
			id = later(id, other, func(i Identity) time.Time { return latest(i.ModifiedAt, i.added()) })
		}
		ids[id.Fingerprint] = id
	}
	out.Identities = []Identity{}
	for _, id := range ids {
		out.Identities = append(out.Identities, id)
	}
	slices.SortFunc(out.Identities, func(x, y Identity) int {
		return cmp.Or(x.added().Compare(y.added()), cmp.Compare(x.Fingerprint, y.Fingerprint))
	})
	for fp, at := range removed {
		out.Removed = append(out.Removed, Tombstone{fp, at})
	}
	slices.SortFunc(out.Removed, func(x, y Tombstone) int {
		return cmp.Or(x.RemovedAt.Compare(y.RemovedAt), cmp.Compare(x.Fingerprint, y.Fingerprint))
	})
	return out, nil
}

// later is the one of x and y with the later time, or of two with the same the
// one whose JSON sorts last, so that it is the same one on every PC.
func later[T any](x, y T, at func(T) time.Time) T {
	c := at(x).Compare(at(y))
	if c == 0 {
		jx, _ := json.Marshal(x)
		jy, _ := json.Marshal(y)
		c = bytes.Compare(jx, jy)
	}
	if c < 0 {
		return y
	}
	return x
}

func latest(x, y time.Time) time.Time {
	if y.After(x) {
		return y
	}
	return x
}

// earliest is the earlier of x and y that is not zero.
func earliest(x, y time.Time) time.Time {
	if x.IsZero() || !y.IsZero() && y.Before(x) {
		return y
	}
	return x
}
