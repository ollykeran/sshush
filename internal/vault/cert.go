package vault

import (
	"bytes"
	"fmt"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	ssh "golang.org/x/crypto/ssh"
)

// withCertificate is certs with cert after the rest, for as long as lifetime,
// or with none for as long as it is valid. A new slice is returned: identities
// are copied with the slices they hold.
func withCertificate(certs []Certificate, cert *ssh.Certificate, lifetime time.Duration) []Certificate {
	c := Certificate{Blob: cert.Marshal()}
	if lifetime > 0 {
		c.ExpiresAt = time.Now().UTC().Add(lifetime)
	}
	return append(certsWithout(certs, func(old Certificate) bool { return bytes.Equal(old.Blob, c.Blob) }), c)
}

func certsWithout(certs []Certificate, drop func(Certificate) bool) []Certificate {
	var out []Certificate
	for _, c := range certs {
		if !drop(c) {
			out = append(out, c)
		}
	}
	return out
}

// parseCert is c's certificate, or nil for one that does not parse.
func parseCert(c Certificate) *ssh.Certificate {
	pub, err := ssh.ParsePublicKey(c.Blob)
	if err != nil {
		return nil
	}
	cert, _ := pub.(*ssh.Certificate)
	return cert
}

// save stores id in place of the identity with its fingerprint, and writes the
// vault. The caller holds a.mu.
func (a *VaultAgent) save(id Identity) error {
	if err := a.store.AddOrReplaceIdentity(id); err != nil {
		return fmt.Errorf("vault: store identity: %w", err)
	}
	if err := a.store.Save(); err != nil {
		return fmt.Errorf("vault: save store: %w", err)
	}
	return nil
}

// dropExpiredCerts takes certificates that have expired off the store's
// identities, and reports whether there were any to save. The caller holds
// a.mu.
func (a *VaultAgent) dropExpiredCerts(now time.Time) (bool, error) {
	any := false
	for _, id := range a.store.AllIdentities() {
		kept := certsWithout(id.Certificates, func(c Certificate) bool {
			cert := parseCert(c)
			if cert == nil {
				return true
			}
			if !agent.CertExpired(cert, now) && (c.ExpiresAt.IsZero() || now.Before(c.ExpiresAt)) {
				return false
			}
			if a.onExpired != nil {
				a.onExpired(id.Fingerprint, id.Comment, cert)
			}
			return true
		})
		if len(kept) == len(id.Certificates) {
			continue
		}
		any = true
		id.Certificates = kept
		if err := a.store.AddOrReplaceIdentity(id); err != nil {
			return any, fmt.Errorf("vault: store identity: %w", err)
		}
	}
	return any, nil
}

// OnCertExpired implements [agent.ExpiryNotifier].
func (a *VaultAgent) OnCertExpired(f func(fp, comment string, cert *ssh.Certificate)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.onExpired = f
}

// SetCertificate implements [agent.CertificateSetter]. The certificate is kept
// in the vault.
func (a *VaultAgent) SetCertificate(cert *ssh.Certificate) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.masterKey == nil {
		return agent.ErrVaultLocked
	}
	id, ok := a.identity(fingerprint(cert))
	if !ok {
		return agent.ErrIdentityNotFound
	}
	others := certsWithout(id.Certificates, func(c Certificate) bool {
		old := parseCert(c)
		return old == nil || agent.SameIssue(old, cert)
	})
	id.Certificates = withCertificate(others, cert, 0)
	return a.save(id)
}

// hasCertificate reports whether cert is one of those the key fp has.
func (a *VaultAgent) hasCertificate(fp string, cert *ssh.Certificate) bool {
	id, _ := a.identity(fp)
	blob := cert.Marshal()
	for _, c := range id.Certificates {
		if bytes.Equal(c.Blob, blob) {
			return true
		}
	}
	return false
}

// removeCertificate takes cert off its key. The caller holds a.mu.
func (a *VaultAgent) removeCertificate(cert *ssh.Certificate) error {
	blob := string(cert.Marshal())
	id, _ := a.identity(fingerprint(cert))
	kept := certsWithout(id.Certificates, func(c Certificate) bool { return string(c.Blob) == blob })
	if len(kept) < len(id.Certificates) {
		id.Certificates = kept
		return a.save(id)
	}
	if _, gone := a.goneCerts[blob]; gone {
		delete(a.goneCerts, blob)
		return nil
	}
	return errKeyNotFound
}

// certsGone notes that id's certificates go with it. The caller holds a.mu.
func (a *VaultAgent) certsGone(id Identity) {
	for _, c := range id.Certificates {
		a.goneCerts[string(c.Blob)] = struct{}{}
	}
}

// Destinations implements [agent.DestinationKeeper].
func (a *VaultAgent) Destinations(fp string) *agent.Destinations {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if d := a.sessionDest[fp]; d != nil {
		return d
	}
	id, _ := a.identity(fp)
	return agent.StoredDestinations(id.Destinations)
}

// AllDestinations implements [agent.DestinationKeeper].
func (a *VaultAgent) AllDestinations() (map[string]*agent.Destinations, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.masterKey == nil {
		return nil, agent.ErrVaultLocked
	}
	out := map[string]*agent.Destinations{}
	for _, id := range a.store.AllIdentities() {
		if d := a.sessionDest[id.Fingerprint]; d != nil {
			out[id.Fingerprint] = d
		} else if d := agent.StoredDestinations(id.Destinations); d != nil {
			out[id.Fingerprint] = d
		}
	}
	return out, nil
}

// PersistDestinations implements [agent.DestinationKeeper].
func (a *VaultAgent) PersistDestinations(fp string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.masterKey == nil {
		return agent.ErrVaultLocked
	}
	id, ok := a.identity(fp)
	if !ok {
		return agent.ErrIdentityNotFound
	}
	if d := a.sessionDest[fp]; d != nil {
		id.Destinations = d.Raw
	}
	if len(id.Destinations) == 0 {
		return agent.ErrIdentityNotFound
	}
	return a.save(id)
}

var (
	_ agent.CertificateSetter = (*VaultAgent)(nil)
	_ agent.DestinationKeeper = (*VaultAgent)(nil)
	_ agent.ExpiryNotifier    = (*VaultAgent)(nil)
)
