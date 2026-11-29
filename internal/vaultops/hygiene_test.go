package vaultops

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/vault"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func genKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func TestNextComment(t *testing.T) {
	now := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	ids := []vault.IdentityInfo{{Comment: "taken (2026-11)"}, {Comment: "taken (2026-11-2)"}}
	for old, want := range map[string]string{"me@pc": "me@pc (2026-11)", "me (2025-01)": "me (2026-11)", "": "key (2026-11)",
		"taken": "taken (2026-11-3)", "taken (2026-11-2)": "taken (2026-11-3)"} {
		if got := nextComment(old, ids, now); got != want {
			t.Errorf("%q becomes %q, want %q", old, got, want)
		}
	}
}

func TestRotateVerb(t *testing.T) {
	f := startVaultAgent(t, false)
	env := Env{VaultPath: f.vaultPath, SocketPath: f.socketPath}
	if err := f.va.Add(sshagent.AddedKey{PrivateKey: genKey(t), Comment: "work"}); err != nil {
		t.Fatal(err)
	}
	for name, o := range map[string]RotateOptions{"short RSA": {Type: "rsa", Bits: 2048}, "no type": {Type: "dsa"}, "no date": {RetireOn: "soon"}} {
		if _, err := Rotate(env, "work", o); CodeOf(err) != CodeBadRotation {
			t.Errorf("%s: %v", name, err)
		}
	}
	res, err := Rotate(env, "work", RotateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	list, err := List(env)
	if err != nil || len(list.Identities) != 2 {
		t.Fatalf("the vault holds %+v, %v", list.Identities, err)
	}
	for _, id := range list.Identities {
		if id.Fingerprint == res.Old.Fingerprint && (id.Meta.ReplacedBy != res.New.Fingerprint || id.Meta.RetireOn != res.RetireOn) {
			t.Errorf("the old key's details are %+v", id.Meta)
		}
	}
	if _, err := Rotate(env, "work", RotateOptions{}); CodeOf(err) != CodeBadRotation {
		t.Errorf("replaced twice: %v", err)
	}
	if _, err := Rotate(env, "nobody", RotateOptions{}); CodeOf(err) != CodeIdentityNotFound {
		t.Errorf("a key that is not there: %v", err)
	}
}

func TestMergeVerb(t *testing.T) {
	f := startVaultAgent(t, false)
	env := Env{VaultPath: f.vaultPath, SocketPath: f.socketPath}
	data, err := os.ReadFile(f.vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	// Another PC's copy, with a key of its own.
	copied := filepath.Join(filepath.Dir(f.vaultPath), "vault-LAPTOP.json")
	if err := os.WriteFile(copied, data, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := vault.Open(copied)
	if err != nil {
		t.Fatal(err)
	}
	other := vault.NewVaultAgent(store)
	if err := other.Unlock(f.pass); err != nil {
		t.Fatal(err)
	}
	if err := other.Add(sshagent.AddedKey{PrivateKey: genKey(t), Comment: "laptop"}); err != nil {
		t.Fatal(err)
	}
	// And one under another passphrase, and what is no vault at all.
	foreign := filepath.Join(filepath.Dir(f.vaultPath), "vault-OTHER.json")
	fs, err := vault.Open(foreign)
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Init(fs, []byte("another Passphrase 12345!")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(f.vaultPath), "vault-notes.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	same, others := Conflicts(f.vaultPath)
	if len(same) != 1 || same[0] != copied || len(others) != 1 || others[0] != foreign {
		t.Fatalf("found %v and %v", same, others)
	}
	if _, err := Merge(env, foreign); CodeOf(err) != CodeOtherVault {
		t.Errorf("another vault: %v", err)
	}
	if _, err := Merge(env, f.vaultPath); err == nil {
		t.Error("merged the vault with itself")
	}
	moved, err := Merge(env, copied)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(moved); err != nil {
		t.Error(err)
	}
	list, err := List(env)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range list.Identities {
		found = found || id.Comment == "laptop"
	}
	if !found {
		t.Errorf("the vault holds %+v", list.Identities)
	}
	if same, _ := Conflicts(f.vaultPath); len(same) != 0 {
		t.Errorf("it is found again: %v", same)
	}
}
