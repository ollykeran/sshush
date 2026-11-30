package vault

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// A key whose session ends, by the default lifetime or one given to a key the
// vault was keeping, is unloaded and not deleted.
func TestVaultAgent_lifetimesUnload(t *testing.T) {
	for name, tc := range map[string]struct {
		stored   bool
		secs     uint32
		fallback time.Duration
	}{
		"default":             {fallback: time.Hour},
		"given to a kept key": {stored: true, secs: 3600},
	} {
		va, _, _ := newUnlockedVaultAgent(t)
		va.SetDefaultLifetime(tc.fallback)
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		signer, _ := ssh.NewSignerFromKey(priv)
		fp := fingerprint(signer.PublicKey())
		if tc.stored {
			if err := va.addKeyWithAutoload(sshagent.AddedKey{PrivateKey: priv}, true, ""); err != nil {
				t.Fatal(err)
			}
		}
		if err := va.Add(sshagent.AddedKey{PrivateKey: priv, LifetimeSecs: tc.secs}); err != nil {
			t.Fatal(err)
		}
		if _, err := va.Sign(signer.PublicKey(), []byte("x")); err != nil {
			t.Errorf("%s: before: %v", name, err)
		}
		va.mu.Lock()
		at, ok := va.sessionExpiry[fp]
		va.sessionExpiry[fp] = time.Now().Add(-time.Second)
		va.mu.Unlock()
		if !ok || time.Until(at) > time.Hour || time.Until(at) < 59*time.Minute {
			t.Errorf("%s: expires at %v, %v", name, at, ok)
		}
		if _, err := va.Sign(signer.PublicKey(), []byte("x")); err == nil {
			t.Errorf("%s: signed after its lifetime", name)
		}
		if _, kept := va.identity(fp); !kept {
			t.Errorf("%s: deleted from the vault", name)
		}
	}
}

func TestVaultAgent_keyPolicy(t *testing.T) {
	va, _, _ := newUnlockedVaultAgent(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	fp := fingerprint(signer.PublicKey())
	want := agent.KeyPolicy{Confirm: true, Forward: agent.ForwardDeny}
	if err := va.SetKeyPolicy(fp, want); err == nil {
		t.Error("set the policy of a key there is not")
	}
	if err := va.Add(sshagent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	if err := va.SetKeyPolicy(fp, want); err != nil {
		t.Fatal(err)
	}
	if err := va.setIdentityComment(fp, "renamed"); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(va.store.Path())
	if err != nil {
		t.Fatal(err)
	}
	if got := NewVaultAgent(reopened).KeyPolicy(fp); got.Confirm != want.Confirm || got.Forward != want.Forward {
		t.Errorf("reopened: %+v", got)
	}
	if err := va.Lock(nil); err != nil {
		t.Fatal(err)
	}
	if err := va.SetKeyPolicy(fp, agent.KeyPolicy{}); err == nil {
		t.Error("a locked vault let its policy be changed")
	}
}
