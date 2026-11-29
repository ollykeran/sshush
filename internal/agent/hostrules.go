package agent

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/ollykeran/sshush/internal/knownhosts"
	sshagent "golang.org/x/crypto/ssh/agent"
	xknownhosts "golang.org/x/crypto/ssh/knownhosts"
)

// KeyHosts is the hosts a key is offered to: names, or patterns where * is any
// characters and ? any one. A key with none is offered to all. It decides what
// is listed, so that a server is not shown more keys than it takes tries, and
// is no constraint on what a key may sign (see [Destinations] for those).
type KeyHosts struct {
	Hosts []string `json:"hosts"`
	// FromConfig reports that they are a rule of the config's, which comes
	// before what the vault keeps.
	FromConfig bool `json:"from_config,omitempty"`
}

// HostKeeper is implemented by agents that keep the hosts their keys are
// offered to.
type HostKeeper interface {
	// KeyHosts is the hosts of the key fp, locked or not.
	KeyHosts(fp string) []string
	// AllKeyHosts is the hosts of every key that has any, by fingerprint. It
	// fails while the agent is locked.
	AllKeyHosts() (map[string][]string, error)
	SetKeyHosts(fp string, hosts []string) error
}

// HostRules is the config's rules: the hosts of the key with this fingerprint
// and comment, and whether there is a rule for it.
type HostRules func(fp, comment string) (hosts []string, ok bool)

// WithHostRules has keys offered to the hosts rules says, over what the agent
// keeps itself.
func WithHostRules(rules HostRules) ClientOption {
	return func(l *loggingAgent) { l.rules = rules }
}

// HostMatches reports whether one of patterns is for the host called name, as
// known_hosts writes it. One without a port is for every port.
func HostMatches(patterns []string, name string) bool {
	name = strings.ToLower(name)
	bare := name
	if rest, ok := strings.CutPrefix(name, "["); ok {
		bare, _, _ = strings.Cut(rest, "]")
	}
	return slices.ContainsFunc(patterns, func(p string) bool {
		p = strings.ToLower(p)
		return matchPattern(name, p) || matchPattern(bare, p) || matchPattern(name, xknownhosts.Normalize(p))
	})
}

// hostNames is all a host is called, going by its key.
var hostNames = knownhosts.Names

// hostsOf is the hosts k is offered to, none for all.
func (a *loggingAgent) hostsOf(k *sshagent.Key) KeyHosts {
	fp := KeyFingerprint(k)
	if a.rules != nil {
		if hosts, ok := a.rules(fp, k.Comment); ok {
			return KeyHosts{hosts, true}
		}
	}
	if keeper, ok := a.inner.(HostKeeper); ok {
		return KeyHosts{Hosts: keeper.KeyHosts(fp)}
	}
	return KeyHosts{}
}

// offered is keys less those that are for hosts other than the one the
// connection is bound to. All of them are for a connection that is not, as from
// an ssh before 8.9, and for a host that known_hosts has no name for: a key too
// many is better than one that is missing.
func (a *loggingAgent) offered(keys []*sshagent.Key) []*sshagent.Key {
	if len(a.bound.hops) == 0 || len(keys) == 0 {
		return keys
	}
	last := a.bound.hops[len(a.bound.hops)-1]
	if last.forwarded {
		return keys // from there on, to who knows where
	}
	hosts := make([][]string, len(keys))
	var all []string
	for i, k := range keys {
		hosts[i] = a.hostsOf(k).Hosts
		all = append(all, hosts[i]...)
	}
	if len(all) == 0 {
		return keys
	}
	names := hostNames(last.key, all)
	if len(names) == 0 {
		return keys
	}
	var out []*sshagent.Key
	for i, k := range keys {
		if len(hosts[i]) == 0 || slices.ContainsFunc(names, func(n string) bool { return HostMatches(hosts[i], n) }) {
			out = append(out, k)
		}
	}
	return out
}

// keyHostsMessage carries an [OpSetKeyHosts] request.
type keyHostsMessage struct {
	Key   string   `json:"key"`
	Hosts []string `json:"hosts"`
}

// KeyHosts returns the hosts the agent's keys are offered to, by fingerprint.
// Keys that are offered to all are left out.
func (s *Session) KeyHosts() (map[string]KeyHosts, error) {
	var out map[string]KeyHosts
	err := s.jsonOp(OpKeyHosts, nil, &out)
	return out, err
}

// SetKeyHosts changes the hosts a vault's key is offered to, none for all.
// Only a vault keeps them; for any other agent it is [ErrOpUnknown], and they
// are the config's to say.
func (s *Session) SetKeyHosts(fingerprint string, hosts []string) error {
	b, err := json.Marshal(keyHostsMessage{fingerprint, hosts})
	if err != nil {
		return err
	}
	_, err = s.Op(OpSetKeyHosts, b)
	return err
}

// doHostsOp does op, about the hosts keys are offered to, and fills in e.
func (a *loggingAgent) doHostsOp(op byte, payload []byte, e *Event) ([]byte, error) {
	if !a.frontEnd() {
		return nil, ErrRefused
	}
	keeper, _ := a.inner.(HostKeeper)
	if op == OpSetKeyHosts {
		var m keyHostsMessage
		if json.Unmarshal(payload, &m) != nil || m.Key == "" || knownhosts.CheckPatterns(m.Hosts) != nil {
			return nil, ErrBadRequest
		}
		e.KeyFP, e.Detail = m.Key, "hosts="+strings.Join(m.Hosts, " ")
		if len(m.Hosts) == 0 {
			e.Detail = "hosts=all"
		}
		return nil, keeper.SetKeyHosts(m.Key, m.Hosts)
	}
	out := map[string]KeyHosts{}
	if keeper != nil {
		kept, err := keeper.AllKeyHosts()
		if err != nil {
			return nil, err
		}
		for fp, hosts := range kept {
			out[fp] = KeyHosts{Hosts: hosts}
		}
	}
	keys, err := a.inner.List()
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if h := a.hostsOf(k); h.FromConfig {
			out[KeyFingerprint(k)] = h
		}
	}
	return json.Marshal(out)
}
