package vault

import (
	"slices"

	"github.com/ollykeran/sshush/internal/agent"
)

// KeyHosts implements [agent.HostKeeper].
func (a *VaultAgent) KeyHosts(fp string) []string {
	id, _ := a.identity(fp)
	return id.Hosts
}

// AllKeyHosts implements [agent.HostKeeper].
func (a *VaultAgent) AllKeyHosts() (map[string][]string, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.masterKey == nil {
		return nil, agent.ErrVaultLocked
	}
	out := map[string][]string{}
	for _, id := range a.store.AllIdentities() {
		if len(id.Hosts) > 0 {
			out[id.Fingerprint] = id.Hosts
		}
	}
	return out, nil
}

// SetKeyHosts implements [agent.HostKeeper]. The hosts are kept in the vault.
func (a *VaultAgent) SetKeyHosts(fp string, hosts []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.masterKey == nil {
		return agent.ErrVaultLocked
	}
	id, ok := a.identity(fp)
	if !ok {
		return agent.ErrIdentityNotFound
	}
	id.Hosts = slices.Clone(hosts)
	return a.save(id)
}

var _ agent.HostKeeper = (*VaultAgent)(nil)
