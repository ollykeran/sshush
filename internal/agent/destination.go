package agent

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// extensionDestinations is the constraint ssh-add -h puts on a key: the hosts
// it may be used for, and forwarded through.
const extensionDestinations = "restrict-destination-v00@openssh.com"

// maxDestinations is OpenSSH's AGENT_MAX_DEST_CONSTRAINTS.
const maxDestinations = 1024

var errConstraint = errors.New("agent: malformed destination constraint")

// destHop is one end of a destination constraint. The keys are compared as
// blobs, so that those of a type this program does not know still match.
type destHop struct {
	user, host string
	keys       []destKey
}

type destKey struct {
	blob []byte
	isCA bool
}

type destination struct{ from, to destHop }

// Destinations is what a key is constrained to. A nil *Destinations is no
// constraint; one that lists nothing allows nothing.
type Destinations struct {
	// Raw is the constraint as the client gave it.
	Raw  []byte
	list []destination
}

// DestinationKeeper is implemented by agents that keep [Destinations] for
// their keys. The wrapper each connection is served through enforces them.
type DestinationKeeper interface {
	// Destinations is what the key fp is constrained to, locked or not.
	Destinations(fp string) *Destinations
	// AllDestinations is every constraint, by fingerprint. It fails while the
	// agent is locked.
	AllDestinations() (map[string]*Destinations, error)
	// PersistDestinations keeps the constraint of the key fp beyond this run
	// of the agent.
	PersistDestinations(fp string) error
}

// DestinationsOf is the destinations among the constraints a key is added
// with, nil for none. Any other constraint is an error: one that is not
// understood cannot be kept to.
func DestinationsOf(exts []sshagent.ConstraintExtension) (*Destinations, error) {
	var d *Destinations
	for _, e := range exts {
		if e.ExtensionName != extensionDestinations {
			return nil, fmt.Errorf("agent: constraint %q is not supported", e.ExtensionName)
		}
		if d != nil {
			return nil, errConstraint
		}
		var err error
		if d, err = parseDestinations(e.ExtensionDetails); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// StoredDestinations is the destinations with this Raw: nil for empty, and for
// what does not parse one that allows nothing.
func StoredDestinations(raw []byte) *Destinations {
	if len(raw) == 0 {
		return nil
	}
	d, err := parseDestinations(raw)
	if err != nil {
		return &Destinations{Raw: raw}
	}
	return d
}

func parseDestinations(raw []byte) (*Destinations, error) {
	d := &Destinations{Raw: bytes.Clone(raw)}
	for rest := d.Raw; len(rest) > 0; {
		var item struct {
			Constraint []byte
			Rest       []byte `ssh:"rest"`
		}
		if ssh.Unmarshal(rest, &item) != nil || len(d.list) >= maxDestinations {
			return nil, errConstraint
		}
		rest = item.Rest
		var c struct{ From, To, Reserved []byte }
		if ssh.Unmarshal(item.Constraint, &c) != nil {
			return nil, errConstraint
		}
		from, err := parseHop(c.From)
		if err != nil {
			return nil, err
		}
		to, err := parseHop(c.To)
		if err != nil {
			return nil, err
		}
		if (from.host == "") != (len(from.keys) == 0) || from.user != "" || to.host == "" || len(to.keys) == 0 {
			return nil, errConstraint
		}
		d.list = append(d.list, destination{from, to})
	}
	if len(d.list) == 0 {
		return nil, errConstraint
	}
	return d, nil
}

func parseHop(b []byte) (destHop, error) {
	var h struct {
		User, Host string
		Reserved   []byte
		Rest       []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(b, &h) != nil {
		return destHop{}, errConstraint
	}
	hop := destHop{user: h.User, host: h.Host}
	for rest := h.Rest; len(rest) > 0; {
		var k struct {
			Blob []byte
			IsCA bool
			Rest []byte `ssh:"rest"`
		}
		if ssh.Unmarshal(rest, &k) != nil || len(k.Blob) == 0 {
			return destHop{}, errConstraint
		}
		hop.keys = append(hop.keys, destKey{k.Blob, k.IsCA})
		rest = k.Rest
	}
	return hop, nil
}

// Lines describes d for people, a line for each destination, as ssh-add -h
// takes them: "github.com", "jump>git@inner".
func (d *Destinations) Lines() []string {
	if d == nil {
		return nil
	}
	if len(d.list) == 0 {
		return []string{"(nowhere)"}
	}
	var out []string
	for _, c := range d.list {
		to := c.to.host
		if c.to.user != "" {
			to = c.to.user + "@" + to
		}
		if c.from.host != "" {
			to = c.from.host + ">" + to
		}
		out = append(out, escape(to))
	}
	return out
}

// allows reports whether one of d's constraints covers going from the host
// with key from, nil for here, to the one with key to, nil for any. user is
// who is signed in as there, "" when that does not matter.
func (d *Destinations) allows(from, to ssh.PublicKey, user string) bool {
	for _, c := range d.list {
		if from == nil {
			if c.from.host != "" || len(c.from.keys) != 0 {
				continue
			}
		} else if !c.from.matches(from) {
			continue
		}
		if to != nil && !c.to.matches(to) {
			continue
		}
		if c.to.user != "" && user != "" && !matchPattern(user, c.to.user) {
			continue
		}
		return true
	}
	return false
}

// matches reports whether the host key is one of h's, or a certificate for
// its host name from a CA of h's.
func (h destHop) matches(key ssh.PublicKey) bool {
	cert, isCert := key.(*ssh.Certificate)
	for _, k := range h.keys {
		switch {
		case k.isCA != isCert:
		case !isCert:
			if bytes.Equal(k.blob, key.Marshal()) {
				return true
			}
		case bytes.Equal(k.blob, cert.SignatureKey.Marshal()) && hostCertFor(cert, h.host):
			return true
		}
	}
	return false
}

// hostCertFor reports whether cert is valid now for the host name. One with no
// principals, which is for any host, is not taken.
func hostCertFor(cert *ssh.Certificate, host string) bool {
	if cert.CertType != ssh.HostCert || cert.Signature == nil || cert.Signature.Format == ssh.KeyAlgoRSA {
		return false
	}
	for _, p := range cert.ValidPrincipals {
		if matchPattern(strings.ToLower(host), strings.ToLower(p)) {
			return new(ssh.CertChecker).CheckCert(p, cert) == nil
		}
	}
	return false
}

// matchPattern reports whether s matches pattern, where * is any characters
// and ? any one, as OpenSSH's match_pattern does.
func matchPattern(s, pattern string) bool {
	star, mark, i, j := -1, 0, 0, 0
	for i < len(s) {
		switch {
		case j < len(pattern) && pattern[j] == '*':
			star, mark = j, i
			j++
		case j < len(pattern) && (pattern[j] == '?' || pattern[j] == s[i]):
			i++
			j++
		case star >= 0:
			mark++
			i, j = mark, star+1
		default:
			return false
		}
	}
	return strings.Trim(pattern[j:], "*") == ""
}

// KeyConstraints returns the destinations the agent's keys are constrained to,
// described for people, by fingerprint. Keys with none are left out.
func (s *Session) KeyConstraints() (map[string][]string, error) {
	var out map[string][]string
	err := s.jsonOp(OpKeyConstraints, nil, &out)
	return out, err
}

// PersistConstraints has a vault keep the destinations the key with this
// fingerprint is constrained to. One that has none reports
// [ErrIdentityNotFound]; only a vault can.
func (s *Session) PersistConstraints(fingerprint string) error {
	_, err := s.Op(OpPersistConstraints, []byte(fingerprint))
	return err
}
