package vault

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/ollykeran/sshush/internal/agent"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func wrapFixture(t *testing.T) (*VaultAgent, []byte) {
	t.Helper()
	store, err := Open(filepath.Join(t.TempDir(), "vault.json"))
	if err != nil {
		t.Fatal(err)
	}
	pass := []byte("a passphrase")
	if err := Init(store, pass); err != nil {
		t.Fatal(err)
	}
	return NewVaultAgent(store), pass
}

func TestUnlockWrapped(t *testing.T) {
	va, pass := wrapFixture(t)
	key := bytes.Repeat([]byte{3}, 32)
	k, err := WrapMasterKey(va.store, Credential{Passphrase: pass}, key)
	if err != nil || !bytes.Equal(k.VaultID, ID(va.store)) {
		t.Fatalf("%+v, %v", k, err)
	}
	if _, err := WrapMasterKey(va.store, Credential{Passphrase: []byte("no")}, key); !errors.Is(err, ErrWrongPassphrase) {
		t.Errorf("wrong passphrase: %v", err)
	}
	if _, err := WrapMasterKey(va.store, Credential{Passphrase: pass}, key[:16]); err == nil {
		t.Error("took a short key")
	}
	other := bytes.Repeat([]byte{4}, 32)
	if err := va.UnlockWrapped(other, k.Wrapped); !errors.Is(err, errWrongPassphrase) {
		t.Errorf("another key: %v", err)
	}
	// Something that decrypts, but to a key that is not the vault's.
	fake, _ := encryptBlob(key, other)
	if err := va.UnlockWrapped(key, fake); !errors.Is(err, errWrongPassphrase) {
		t.Errorf("another master key: %v", err)
	}
	short, _ := encryptBlob(key, []byte("short"))
	if err := va.UnlockWrapped(key, short); !errors.Is(err, errWrongPassphrase) {
		t.Errorf("a short master key: %v", err)
	}
	if _, unlocked := va.UnlockedSince(); unlocked {
		t.Fatal("unlocked by one of those")
	}
	if err := va.UnlockWrapped(key, k.Wrapped); err != nil {
		t.Fatal(err)
	}
	if err := va.UnlockWrapped(key, k.Wrapped); !errors.Is(err, errAgentNotLocked) {
		t.Errorf("again: %v", err)
	}
}

// The op is answered to one who proves nothing but that the agent is unlocked
// with nothing.
func TestWrapMasterKeyOp_needsACredential(t *testing.T) {
	va, pass := wrapFixture(t)
	if err := va.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	for _, payload := range [][]byte{nil, {1, 2, 3},
		ssh.Marshal(wrapRequestWire{Key: make([]byte, 32)}),
		ssh.Marshal(wrapRequestWire{Credential: pass, Key: make([]byte, 8)}),
		ssh.Marshal(wrapRequestWire{CredKind: 9, Credential: pass, Key: make([]byte, 32)}),
	} {
		if data, err := agent.DecodeOpResponse(va.handleOp(agent.EncodeOpRequest(agent.OpWrapMasterKey, payload))); err == nil {
			t.Errorf("%x: answered %x", payload, data)
		}
	}
}

// Locking frees the master key, so nothing may be using it.
func TestLockWhileSigning(t *testing.T) {
	va, pass := wrapFixture(t)
	if err := va.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(nil)
	if err := va.Add(sshagent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	pub, _ := ssh.NewPublicKey(priv.Public())
	key := bytes.Repeat([]byte{3}, 32)
	k, err := WrapMasterKey(va.store, Credential{Passphrase: pass}, key)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 300 {
				_, _ = va.Sign(pub, []byte("data"))
			}
		})
	}
	for range 300 {
		_ = va.Lock(nil)
		if err := va.UnlockWrapped(key, k.Wrapped); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	if _, err := va.Sign(pub, []byte("data")); err != nil {
		t.Error(err)
	}
}
