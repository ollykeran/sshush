// Package hostrules finds and changes the hosts keys are offered to, which the
// config's [[agent.rules]] and the vault both hold. The config comes first.
package hostrules

import (
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/knownhosts"
	"github.com/ollykeran/sshush/internal/utils"
	"github.com/ollykeran/sshush/internal/vault"
	ssh "golang.org/x/crypto/ssh"
)

// resolved is rules with the files they name replaced by fingerprints.
func resolved(rules []config.KeyRule) []config.KeyRule {
	out := slices.Clone(rules)
	for i, r := range out {
		if strings.HasPrefix(r.Key, "SHA256:") || !strings.ContainsAny(r.Key, `/\`) {
			continue
		}
		if info, err := keys.ReadPublic(utils.ExpandHomeDirectory(r.Key)); err == nil {
			out[i].Key = ssh.FingerprintSHA256(info.PublicKey)
		}
	}
	return out
}

func find(rules []config.KeyRule, fp, comment string) ([]string, bool) {
	for _, r := range rules {
		if r.Key == fp || comment != "" && r.Key == comment {
			return r.Hosts, true
		}
	}
	return nil, false
}

// Follow is the rules in cfg, and as the file it was loaded from changes, those
// the file has then. While it cannot be loaded they stay as they were.
func Follow(cfg config.Config) agent.HostRules {
	var mu sync.Mutex
	rules := resolved(cfg.Rules)
	var modified time.Time
	var size int64
	look := func() {
		fi, err := os.Stat(cfg.Path)
		if err != nil || fi.ModTime().Equal(modified) && fi.Size() == size {
			return
		}
		modified, size = fi.ModTime(), fi.Size()
		if now, err := config.LoadConfig(cfg.Path); err == nil {
			rules = resolved(now.Rules)
		}
	}
	return func(fp, comment string) ([]string, bool) {
		mu.Lock()
		defer mu.Unlock()
		if cfg.Path != "" {
			look()
		}
		return find(rules, fp, comment)
	}
}

// Key is a key and the hosts it is offered to.
type Key struct {
	Public  ssh.PublicKey
	Comment string
	agent.KeyHosts
}

// Fingerprint is the key's.
func (k Key) Fingerprint() string { return ssh.FingerprintSHA256(k.Public) }

// List is the agent's keys, certificates left out, with the hosts each is
// offered to: as the agent says, or for one that keeps none as cfg does.
func List(s *agent.Session, cfg config.Config) ([]Key, error) {
	list, err := s.List()
	if err != nil {
		return nil, err
	}
	hosts, err := s.KeyHosts()
	switch {
	case errors.Is(err, agent.ErrOpUnknown), errors.Is(err, agent.ErrOpUnsupported):
		hosts = map[string]agent.KeyHosts{}
		rules := resolved(cfg.Rules)
		for _, k := range list {
			fp := agent.KeyFingerprint(k)
			if h, ok := find(rules, fp, k.Comment); ok {
				hosts[fp] = agent.KeyHosts{Hosts: h, FromConfig: true}
			}
		}
	case err != nil:
		return nil, err
	}
	var out []Key
	for _, k := range agent.WithoutCertificates(list) {
		pub, err := ssh.ParsePublicKey(k.Blob)
		if err != nil || agent.CertOf(pub) != nil {
			continue
		}
		out = append(out, Key{pub, k.Comment, hosts[agent.KeyFingerprint(pub)]})
	}
	return out, nil
}

// All is List and, after them, the keys of the agent's vault that are not
// loaded: their hosts are for when they are.
func All(s *agent.Session, cfg config.Config) ([]Key, error) {
	list, err := List(s, cfg)
	if err != nil {
		return nil, err
	}
	listing, err := vault.Identities(s)
	if err != nil {
		return list, nil // not a vault's, or none that says
	}
	hosts, err := s.KeyHosts()
	if err != nil {
		return nil, err
	}
	rules := resolved(cfg.Rules)
	for _, id := range listing.Identities {
		pub, err := ssh.ParsePublicKey(id.PublicKey)
		if err != nil || slices.ContainsFunc(list, func(k Key) bool { return k.Fingerprint() == id.Fingerprint }) {
			continue
		}
		h := hosts[id.Fingerprint]
		if cfg.OwnsAgentKeys() {
			if r, ok := find(rules, id.Fingerprint, id.Comment); ok {
				h = agent.KeyHosts{Hosts: r, FromConfig: true}
			}
		}
		list = append(list, Key{pub, id.Comment, h})
	}
	return list, nil
}

// Find is the one of list with this fingerprint or comment. With name "" it is
// the only one.
func Find(list []Key, name string) (Key, error) {
	var got []Key
	for _, k := range list {
		if name == "" || k.Fingerprint() == name || k.Comment == name {
			got = append(got, k)
		}
	}
	switch {
	case len(got) == 1:
		return got[0], nil
	case len(list) == 0:
		return Key{}, errors.New("the agent holds no keys; add one, or unlock it, first")
	case name == "":
		return Key{}, errors.New("the agent holds several keys; name one by its fingerprint or comment")
	case len(got) == 0:
		return Key{}, errors.New("the agent holds no key " + name)
	}
	return Key{}, errors.New("several keys are called " + name + "; name it by its fingerprint")
}

// Set offers k to hosts, none for all: where its hosts are kept now, else in
// the vault when the agent is one, else in the config.
func Set(s *agent.Session, cfg config.Config, k Key, hosts []string) error {
	if err := knownhosts.CheckPatterns(hosts); err != nil {
		return err
	}
	if !k.FromConfig {
		err := s.SetKeyHosts(k.Fingerprint(), hosts)
		if !errors.Is(err, agent.ErrOpUnknown) && !errors.Is(err, agent.ErrOpUnsupported) {
			return err
		}
	}
	if !cfg.OwnsAgentKeys() || cfg.Path == "" {
		return errors.New("the agent's rules are in the config of the sshush that runs it; change them there")
	}
	names := []string{k.Fingerprint()}
	if k.Comment != "" {
		names = append(names, k.Comment)
	}
	for _, r := range cfg.Rules {
		for _, res := range resolved([]config.KeyRule{r}) {
			if res.Key == k.Fingerprint() && !slices.Contains(names, r.Key) {
				names = append(names, r.Key)
			}
		}
	}
	return config.WriteKeyRule(cfg.Path, names, hosts)
}
