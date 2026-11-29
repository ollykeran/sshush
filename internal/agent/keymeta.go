package agent

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ollykeran/sshush/internal/hw"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// KeyMeta is what is kept about a key for whoever looks after it. None of it
// changes what the key may do.
type KeyMeta struct {
	AddedAt time.Time `json:"added_at,omitzero"`
	// LastUsed is when the key last signed for a program other than sshush's
	// own front ends, and LastSHA1 when that was with SHA-1 (ssh-rsa).
	LastUsed time.Time `json:"last_used,omitzero"`
	LastSHA1 time.Time `json:"last_sha1,omitzero"`
	// UseSince is since when use has been recorded, zero when it is not: a
	// LastUsed that is zero says nothing about before then.
	UseSince time.Time `json:"use_since,omitzero"`
	// ExpiresOn is the date, as [DateFormat], to be reminded to replace the
	// key on. Nothing happens to the key then.
	ExpiresOn string   `json:"expires_on,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	Notes     string   `json:"notes,omitempty"`
	Notify    bool     `json:"notify,omitempty"` // say when it is used
	// RetireOn is the date to remove the key on, once it has been replaced, by
	// the key with the fingerprint ReplacedBy.
	RetireOn   string `json:"retire_on,omitempty"`
	ReplacedBy string `json:"replaced_by,omitempty"`
	// Hardware says what device the key is in, nil for none.
	Hardware *hw.Info `json:"hardware,omitempty"`
}

// DateFormat is how dates are written in a [KeyMeta].
const DateFormat = time.DateOnly

// KeyMetaEdit changes those of a key's details that are not nil.
type KeyMetaEdit struct {
	ExpiresOn  *string   `json:"expires_on,omitempty"`
	Tags       *[]string `json:"tags,omitempty"`
	Notes      *string   `json:"notes,omitempty"`
	Notify     *bool     `json:"notify,omitempty"`
	RetireOn   *string   `json:"retire_on,omitempty"`
	ReplacedBy *string   `json:"replaced_by,omitempty"`
}

// The most there may be of a key's details.
const (
	maxTags  = 32
	maxTag   = 64
	maxNotes = 4096
)

// Check says what is wrong with e, if anything.
func (e KeyMetaEdit) Check() error {
	for _, d := range []*string{e.ExpiresOn, e.RetireOn} {
		if d == nil || *d == "" {
			continue
		}
		if _, err := time.Parse(DateFormat, *d); err != nil {
			return fmt.Errorf("%q is not a date such as 2027-01-31", *d)
		}
	}
	if e.Tags != nil {
		if len(*e.Tags) > maxTags {
			return fmt.Errorf("a key has at most %d tags", maxTags)
		}
		for _, t := range *e.Tags {
			bad := func(r rune) bool { return r == ',' || unicode.IsSpace(r) || !unicode.IsPrint(r) }
			if t == "" || len(t) > maxTag || !utf8.ValidString(t) || strings.ContainsFunc(t, bad) {
				return fmt.Errorf("%q is not a tag: one is a word of at most %d bytes, with no comma", t, maxTag)
			}
		}
	}
	if e.Notes != nil {
		bad := func(r rune) bool { return !unicode.IsPrint(r) && r != '\n' && r != '\t' }
		if len(*e.Notes) > maxNotes || !utf8.ValidString(*e.Notes) || strings.ContainsFunc(*e.Notes, bad) {
			return fmt.Errorf("notes are text of at most %d bytes", maxNotes)
		}
	}
	if e.ReplacedBy != nil && *e.ReplacedBy != "" && !strings.HasPrefix(*e.ReplacedBy, "SHA256:") {
		return fmt.Errorf("%q is not a fingerprint", *e.ReplacedBy)
	}
	return nil
}

// Apply makes the changes to m.
func (e KeyMetaEdit) Apply(m *KeyMeta) {
	set := func(to *string, v *string) {
		if v != nil {
			*to = *v
		}
	}
	set(&m.ExpiresOn, e.ExpiresOn)
	set(&m.Notes, e.Notes)
	set(&m.RetireOn, e.RetireOn)
	set(&m.ReplacedBy, e.ReplacedBy)
	if e.Tags != nil {
		m.Tags = slices.Compact(slices.Sorted(slices.Values(*e.Tags)))
	}
	if e.Notify != nil {
		m.Notify = *e.Notify
	}
}

// MetaKeeper keeps keys' details. A vault agent is one; for a keyring it is
// package keymeta's file.
type MetaKeeper interface {
	// AllKeyMeta is the details of every key that has any, by fingerprint.
	AllKeyMeta() (map[string]KeyMeta, error)
	EditKeyMeta(fp string, e KeyMetaEdit) error
	// KeyUsed notes that the key signed, with SHA-1 or not.
	KeyUsed(fp string, sha1 bool)
}

// WithKeyMeta has m keep the details of an agent that does not itself.
func WithKeyMeta(m MetaKeeper) ClientOption {
	return func(l *loggingAgent) { l.meta = m }
}

func (a *loggingAgent) metaKeeper() MetaKeeper {
	if m, ok := a.inner.(MetaKeeper); ok {
		return m
	}
	return a.meta
}

// used notes that key signed, unless it was for a front end: a selftest is no
// use of a key. Signing commits is.
func (a *loggingAgent) used(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) {
	m := a.metaKeeper()
	if m == nil || a.client.isSSHush() && !strings.HasPrefix(strings.ToLower(a.client.App()), "sshush-sign") {
		return
	}
	// Only for a login: what other things are signed with is their business.
	sha1 := flags&(sshagent.SignatureFlagRsaSha256|sshagent.SignatureFlagRsaSha512) == 0 &&
		BaseKey(key).Type() == ssh.KeyAlgoRSA && signedSession(data) != nil
	m.KeyUsed(KeyFingerprint(key), sha1)
}

// keyMetaMessage carries an [OpEditKeyMeta] request.
type keyMetaMessage struct {
	Key  string      `json:"key"`
	Edit KeyMetaEdit `json:"edit"`
}

// KeyMeta returns the details kept of the agent's keys, by fingerprint.
func (s *Session) KeyMeta() (map[string]KeyMeta, error) {
	var out map[string]KeyMeta
	err := s.jsonOp(OpKeyMeta, nil, &out)
	return out, err
}

// EditKeyMeta changes the details kept of a key.
func (s *Session) EditKeyMeta(fingerprint string, e KeyMetaEdit) error {
	if err := e.Check(); err != nil {
		return err
	}
	b, err := json.Marshal(keyMetaMessage{fingerprint, e})
	if err != nil {
		return err
	}
	_, err = s.Op(OpEditKeyMeta, b)
	return err
}

// doMetaOp does op, about keys' details, for those [OpEvents] is for: they say
// when keys are used, and notes are private.
func (a *loggingAgent) doMetaOp(op byte, payload []byte, e *Event) ([]byte, error) {
	if !a.frontEnd() {
		return nil, ErrRefused
	}
	m := a.metaKeeper()
	_, inner := a.inner.(MetaKeeper)
	if op == OpKeyMeta {
		if !inner && a.keyringLocked() {
			return nil, ErrVaultLocked
		}
		all, err := m.AllKeyMeta()
		if err != nil {
			return nil, err
		}
		return json.Marshal(a.withHardware(all))
	}
	var msg keyMetaMessage
	if json.Unmarshal(payload, &msg) != nil || msg.Key == "" || msg.Edit.Check() != nil {
		return nil, ErrBadRequest
	}
	if !inner && !a.holds(msg.Key) {
		return nil, ErrIdentityNotFound
	}
	e.KeyFP = msg.Key
	return nil, m.EditKeyMeta(msg.Key, msg.Edit)
}

// keyringLocked reports whether the keyring inside is locked.
func (a *loggingAgent) keyringLocked() bool {
	p, ok := a.inner.(KeyPolicer)
	if !ok {
		return false
	}
	_, err := p.KeyPolicies()
	return err != nil
}

// holds reports whether the agent lists the key fp.
func (a *loggingAgent) holds(fp string) bool {
	keys, err := a.inner.List()
	return err == nil && slices.ContainsFunc(a.withCards(keys), func(k *sshagent.Key) bool { return KeyFingerprint(k) == fp })
}
