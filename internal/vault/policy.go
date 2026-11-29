package vault

import (
	"fmt"

	"github.com/ollykeran/sshush/internal/agent"
)

func (id Identity) policy() agent.KeyPolicy {
	return agent.KeyPolicy{Confirm: id.Confirm, Forward: id.ForwardPolicy, Hosts: id.ForwardHosts}
}

// identity returns the stored identity with this fingerprint.
func (a *VaultAgent) identity(fp string) (Identity, bool) {
	for _, id := range a.store.AllIdentities() {
		if id.Fingerprint == fp {
			return id, true
		}
	}
	return Identity{}, false
}

// KeyPolicy implements [agent.KeyPolicer].
func (a *VaultAgent) KeyPolicy(fp string) agent.KeyPolicy {
	id, _ := a.identity(fp)
	return id.policy()
}

// KeyPolicies implements [agent.KeyPolicer].
func (a *VaultAgent) KeyPolicies() (map[string]agent.KeyPolicy, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.masterKey == nil {
		return nil, agent.ErrVaultLocked
	}
	out := map[string]agent.KeyPolicy{}
	for _, id := range a.store.AllIdentities() {
		if p := id.policy(); !p.IsZero() {
			out[id.Fingerprint] = p
		}
	}
	return out, nil
}

// SetKeyPolicy implements [agent.KeyPolicer]. The policy is kept in the vault.
func (a *VaultAgent) SetKeyPolicy(fp string, p agent.KeyPolicy) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.masterKey == nil {
		return agent.ErrVaultLocked
	}
	id, ok := a.identity(fp)
	if !ok {
		return agent.ErrIdentityNotFound
	}
	id.Confirm, id.ForwardPolicy, id.ForwardHosts = p.Confirm, p.Forward, p.Hosts
	if err := a.store.AddOrReplaceIdentity(id); err != nil {
		return fmt.Errorf("vault: store identity: %w", err)
	}
	if err := a.store.Save(); err != nil {
		return fmt.Errorf("vault: save store: %w", err)
	}
	return nil
}

var _ agent.KeyPolicer = (*VaultAgent)(nil)
