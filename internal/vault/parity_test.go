package vault

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func parityKey(t *testing.T) (ed25519.PrivateKey, ssh.Signer) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return priv, s
}

func parityCert(t *testing.T, ca ssh.Signer, pub ssh.PublicKey, d time.Duration) *ssh.Certificate {
	t.Helper()
	c := &ssh.Certificate{Key: pub, CertType: ssh.UserCert, KeyId: "id", ValidBefore: uint64(time.Now().Add(d).Unix())}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return c
}

// reopened is the vault of a as the next run of the agent finds it.
func reopened(t *testing.T, a *VaultAgent, pass []byte) *VaultAgent {
	t.Helper()
	store, err := Open(a.store.Path())
	if err != nil {
		t.Fatal(err)
	}
	b := NewVaultAgent(store)
	if err := b.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	return b
}

func destinationsFor(host ssh.PublicKey) []sshagent.ConstraintExtension {
	type hop struct {
		User, Host string
		Reserved   []byte
	}
	from := ssh.Marshal(hop{})
	to := append(ssh.Marshal(hop{Host: "host"}), ssh.Marshal(struct {
		K  []byte
		CA bool
	}{host.Marshal(), false})...)
	c := ssh.Marshal(struct{ From, To, Reserved []byte }{from, to, nil})
	return []sshagent.ConstraintExtension{{ExtensionName: "restrict-destination-v00@openssh.com",
		ExtensionDetails: ssh.Marshal(struct{ C []byte }{c})}}
}

func TestCertificates_keptWithTheirKey(t *testing.T) {
	a, _, pass := newUnlockedVaultAgent(t)
	priv, s := parityKey(t)
	_, ca := parityKey(t)
	_, ca2 := parityKey(t)
	if err := a.addKeyWithAutoload(sshagent.AddedKey{PrivateKey: priv, Comment: "k"}, true, ""); err != nil {
		t.Fatal(err)
	}
	first := parityCert(t, ca, s.PublicKey(), time.Hour)
	second := parityCert(t, ca, s.PublicKey(), 2*time.Hour)
	other := parityCert(t, ca2, s.PublicKey(), time.Hour)
	if err := a.Add(sshagent.AddedKey{PrivateKey: priv, Certificate: first}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*ssh.Certificate{other, second} {
		if err := a.SetCertificate(c); err != nil {
			t.Fatal(err)
		}
	}
	// Adding the key again takes none of them away, nor its autoload's.
	if err := a.addKeyWithAutoload(sshagent.AddedKey{PrivateKey: priv, Comment: "k"}, true, ""); err != nil {
		t.Fatal(err)
	}
	b := reopened(t, a, pass)
	if list, _ := b.List(); len(list) != 3 {
		t.Fatalf("listed %d after a restart, want the key and two certificates", len(list))
	}
	l, err := b.listing()
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeListing(encodeListing(l))
	if err != nil || len(got.Identities) != 1 || len(got.Identities[0].Certificates) != 2 {
		t.Errorf("listing: %+v, %v", got, err)
	}
	if _, err := b.Sign(first, []byte("x")); err == nil {
		t.Error("the replaced certificate still signs")
	}
	sig, err := b.Sign(second, []byte("x"))
	if err != nil || s.PublicKey().Verify([]byte("x"), sig) != nil {
		t.Errorf("sign with the certificate: %v", err)
	}
	if err := b.Remove(second); err != nil {
		t.Fatal(err)
	}
	if list, _ := b.List(); len(list) != 2 {
		t.Errorf("removing a certificate left %d", len(list))
	}
	if err := b.Remove(s.PublicKey()); err != nil {
		t.Fatal(err)
	}
	if err := b.Remove(other); err != nil {
		t.Errorf("remove a certificate after its key, as ssh-add -d does: %v", err)
	}
	if err := b.Remove(other); err != errKeyNotFound {
		t.Errorf("and again: %v", err)
	}
	_ = b.Lock(nil)
	if err := b.SetCertificate(second); !errors.Is(err, agent.ErrVaultLocked) {
		t.Errorf("locked: %v", err)
	}
}

func TestCertificates_dropWhenExpired(t *testing.T) {
	a, _, pass := newUnlockedVaultAgent(t)
	priv, s := parityKey(t)
	_, ca := parityKey(t)
	var said []string
	a.OnCertExpired(func(fp, _ string, _ *ssh.Certificate) { said = append(said, fp) })
	cert := parityCert(t, ca, s.PublicKey(), 2*time.Second)
	if err := a.Add(sshagent.AddedKey{PrivateKey: priv, Certificate: cert}); err != nil {
		t.Fatal(err)
	}
	if list, _ := a.List(); len(list) != 2 {
		t.Fatalf("listed %d", len(list))
	}
	time.Sleep(time.Until(agent.CertExpiry(cert)) + 50*time.Millisecond)
	if _, err := a.Sign(cert, []byte("x")); err == nil {
		t.Error("an expired certificate signed")
	}
	if list, _ := a.List(); len(list) != 1 || len(said) != 1 {
		t.Errorf("listed %d, said %v", len(list), said)
	}
	if id, _ := reopened(t, a, pass).identity(fingerprint(s.PublicKey())); len(id.Certificates) != 0 {
		t.Error("it is still in the file")
	}
}

func TestDestinations_sessionOrPersisted(t *testing.T) {
	a, _, pass := newUnlockedVaultAgent(t)
	priv, s := parityKey(t)
	_, host := parityKey(t)
	fp := fingerprint(s.PublicKey())
	if err := a.Add(sshagent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	if err := a.PersistDestinations(fp); !errors.Is(err, agent.ErrIdentityNotFound) {
		t.Errorf("persist with none: %v", err)
	}
	if err := a.Add(sshagent.AddedKey{PrivateKey: priv, ConstraintExtensions: destinationsFor(host.PublicKey())}); err != nil {
		t.Fatal(err)
	}
	// Neither of these lifts them.
	if err := a.Add(sshagent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	if err := a.addKeyWithAutoload(sshagent.AddedKey{PrivateKey: priv}, true, ""); err != nil {
		t.Fatal(err)
	}
	if a.Destinations(fp) == nil {
		t.Fatal("adding the key again lifted its constraints")
	}
	if reopened(t, a, pass).Destinations(fp) != nil {
		t.Error("they outlived the agent unasked")
	}
	if err := a.PersistDestinations(fp); err != nil {
		t.Fatal(err)
	}
	b := reopened(t, a, pass)
	if b.Destinations(fp) == nil {
		t.Fatal("they were not kept")
	}
	if err := b.addKeyWithAutoload(sshagent.AddedKey{PrivateKey: priv}, true, ""); err != nil {
		t.Fatal(err)
	}
	if err := changePassphraseForTest(b, pass); err != nil {
		t.Fatal(err)
	}
	if reopened(t, b, []byte("another passphrase entirely")).Destinations(fp) == nil {
		t.Error("a new passphrase lost them")
	}
	// What is stored and cannot be read allows nothing.
	id, _ := b.identity(fp)
	id.Destinations = []byte{1, 2, 3}
	_ = b.store.AddOrReplaceIdentity(id)
	if b.Destinations(fp) == nil {
		t.Error("a broken constraint is taken for none")
	}
}

// changePassphraseForTest changes b's passphrase from old.
func changePassphraseForTest(b *VaultAgent, old []byte) error {
	return b.changePassphrase(Credential{Passphrase: old}, []byte("another passphrase entirely"), nil)
}
