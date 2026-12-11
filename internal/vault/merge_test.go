package vault

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/keys"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// twoCopies is a vault with a key, and a copy of it as another PC has it, both
// unlocked.
func twoCopies(t *testing.T) (a, b *VaultAgent, pass []byte, first string) {
	t.Helper()
	a, _, pass = newUnlockedVaultAgent(t)
	first = addNamed(t, a, "first")
	data, err := os.ReadFile(a.store.Path())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "vault.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	b = NewVaultAgent(store)
	if err := b.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	return a, b, pass, first
}

func addNamed(t *testing.T, a *VaultAgent, comment string) string {
	t.Helper()
	priv, s := parityKey(t)
	if err := a.addKeyWithAutoload(sshagent.AddedKey{PrivateKey: priv, Comment: comment}, true, ""); err != nil {
		t.Fatal(err)
	}
	return fingerprint(s.PublicKey())
}

func removeFP(t *testing.T, a *VaultAgent, fp string) {
	t.Helper()
	id, ok := a.identity(fp)
	if !ok {
		t.Fatalf("%s is not there to remove", fp)
	}
	pub, err := ssh.ParsePublicKey(id.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Remove(pub); err != nil {
		t.Fatal(err)
	}
}

// merged is what the two come to, which must be the same either way round, and
// again.
func merged(t *testing.T, a, b *VaultAgent) map[string]Identity {
	t.Helper()
	x, err := Merge(a.store.file(), b.store.file())
	if err != nil {
		t.Fatal(err)
	}
	y, err := Merge(b.store.file(), a.store.file())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(x, y) {
		t.Errorf("the order makes a difference:\n%+v\n%+v", x, y)
	}
	if z, err := Merge(x, a.store.file()); err != nil || !reflect.DeepEqual(x, z) {
		t.Errorf("merging again makes a difference: %v\n%+v\n%+v", err, x, z)
	}
	out := map[string]Identity{}
	for _, id := range x.Identities {
		out[id.Fingerprint] = id
	}
	return out
}

func TestMerge(t *testing.T) {
	a, b, _, first := twoCopies(t)
	shared := addNamed(t, a, "shared")
	if err := b.store.MergeFile(mustRead(t, a)); err != nil {
		t.Fatal(err)
	}
	onA, onB := addNamed(t, a, "onA"), addNamed(t, b, "onB")
	if err := a.setIdentityComment(shared, "renamed on A"); err != nil {
		t.Fatal(err)
	}
	if err := b.setIdentityComment(shared, "renamed on B, later"); err != nil {
		t.Fatal(err)
	}
	removeFP(t, a, first)
	// Changing it elsewhere, even later, does not undo that.
	if err := b.setIdentityComment(first, "still here"); err != nil {
		t.Fatal(err)
	}
	got := merged(t, a, b)
	if len(got) != 3 || got[onA].Comment != "onA" || got[onB].Comment != "onB" || got[shared].Comment != "renamed on B, later" {
		t.Errorf("got %+v", got)
	}
}

func mustRead(t *testing.T, a *VaultAgent) []byte {
	t.Helper()
	data, err := os.ReadFile(a.store.Path())
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestMerge_removedAndAddedAgain(t *testing.T) {
	a, b, _, _ := twoCopies(t)
	priv, s := parityKey(t)
	fp := fingerprint(s.PublicKey())
	add := func(v *VaultAgent, comment string) {
		t.Helper()
		if err := v.addKeyWithAutoload(sshagent.AddedKey{PrivateKey: priv, Comment: comment}, true, ""); err != nil {
			t.Fatal(err)
		}
	}
	add(a, "old")
	if err := b.store.MergeFile(mustRead(t, a)); err != nil {
		t.Fatal(err)
	}
	removeFP(t, a, fp)
	add(a, "again") // within the clock's resolution of the removal
	// The old one is changed later than that.
	b.store.mu.Lock()
	for i := range b.store.identities {
		b.store.identities[i].ModifiedAt = time.Now().Add(time.Hour)
	}
	b.store.mu.Unlock()
	if got := merged(t, a, b); got[fp].Comment != "again" {
		t.Errorf("got %+v", got[fp])
	}
	removeFP(t, a, fp)
	if got := merged(t, a, b); got[fp].Fingerprint != "" {
		t.Error("it is back")
	}
}

func TestMerge_useIsNoChange(t *testing.T) {
	a, b, _, first := twoCopies(t)
	a.SetTrackUse(true)
	b.SetTrackUse(true)
	if err := a.setIdentityComment(first, "renamed"); err != nil {
		t.Fatal(err)
	}
	b.KeyUsed(first, true)
	got := merged(t, a, b)[first]
	if got.Comment != "renamed" || got.LastUsedAt.IsZero() || got.LastSHA1At.IsZero() {
		t.Errorf("got %+v", got)
	}
}

func TestMerge_otherVault(t *testing.T) {
	a, b, pass, _ := twoCopies(t)
	if err := b.changePassphrase(Credential{Passphrase: pass}, []byte("another Passphrase 12345!"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Merge(a.store.file(), b.store.file()); !errors.Is(err, ErrOtherVault) {
		t.Errorf("merged vaults under different passphrases: %v", err)
	}
	if _, err := callOp(t, a, agent.OpMergeVault, mustRead(t, b)); !errors.Is(err, agent.ErrOtherVault) {
		t.Errorf("the agent merged it: %v", err)
	}
	if _, err := callOp(t, a, agent.OpMergeVault, []byte("{}")); !errors.Is(err, agent.ErrBadRequest) {
		t.Errorf("what is no vault: %v", err)
	}
	if err := a.Lock(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := callOp(t, a, agent.OpMergeVault, mustRead(t, b)); !errors.Is(err, agent.ErrVaultLocked) {
		t.Errorf("locked: %v", err)
	}
}

// overwrite puts b's file in place of a's, as a sync program does.
func overwrite(t *testing.T, a, b *VaultAgent) {
	t.Helper()
	if err := os.WriteFile(a.store.Path(), mustRead(t, b), 0o600); err != nil {
		t.Fatal(err)
	}
	// File times may be too coarse to tell.
	later := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(a.store.Path(), later, later); err != nil {
		t.Fatal(err)
	}
}

func TestSync_fileChangedUnderneath(t *testing.T) {
	a, b, pass, first := twoCopies(t)
	onA, onB := addNamed(t, a, "onA"), addNamed(t, b, "onB")
	overwrite(t, a, b) // onA is in a's memory alone
	if list, err := a.List(); err != nil || len(list) != 3 {
		t.Fatalf("listed %v, %v", list, err)
	}
	// And it is in the file again, for whoever reads that next.
	next := reopened(t, a, pass)
	for _, fp := range []string{first, onA, onB} {
		if _, ok := next.identity(fp); !ok {
			t.Errorf("%s is not in the file", fp)
		}
	}
	// A write merges as well.
	removeFP(t, b, first)
	overwrite(t, a, b)
	third := addNamed(t, a, "third")
	next = reopened(t, a, pass)
	if _, ok := next.identity(first); ok {
		t.Error("a key that was removed elsewhere is back")
	}
	for _, fp := range []string{onA, onB, third} {
		if _, ok := next.identity(fp); !ok {
			t.Errorf("%s is gone", fp)
		}
	}
}

func TestSync_passphraseChangedElsewhere(t *testing.T) {
	a, b, pass, first := twoCopies(t)
	newPass := []byte("another Passphrase 12345!")
	if err := b.changePassphrase(Credential{Passphrase: pass}, newPass, nil); err != nil {
		t.Fatal(err)
	}
	onB := addNamed(t, b, "onB")
	overwrite(t, a, b)
	want := string(mustRead(t, a))
	// What is unlocked is served, and the file left alone.
	if list, err := a.List(); err != nil || len(list) != 1 {
		t.Errorf("listed %v, %v", list, err)
	}
	if err := a.setIdentityComment(first, "x"); !errors.Is(err, ErrOtherVault) {
		t.Errorf("wrote over a vault under another passphrase: %v", err)
	}
	if err := a.Lock(nil); err != nil {
		t.Fatal(err)
	}
	if string(mustRead(t, a)) != want {
		t.Fatal("the file was changed")
	}
	if err := a.Unlock(pass); err == nil {
		t.Error("the old passphrase unlocks it")
	}
	if err := a.Unlock(newPass); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.identity(onB); !ok {
		t.Error("what the other PC added is not there")
	}
}

func TestSync_damagedFile(t *testing.T) {
	a, _, _, first := twoCopies(t)
	if err := os.WriteFile(a.store.Path(), []byte(`{"version": 1, "meta`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.setIdentityComment(first, "x"); !errors.Is(err, ErrChanged) {
		t.Errorf("got %v", err)
	}
	if list, err := a.List(); err != nil || len(list) != 1 {
		t.Errorf("listed %v, %v", list, err)
	}
	// Deleted, it is written anew.
	if err := os.Remove(a.store.Path()); err != nil {
		t.Fatal(err)
	}
	if err := a.setIdentityComment(first, "y"); err != nil {
		t.Error(err)
	}
}

func TestSync_rekeyTakesWhatOthersWrote(t *testing.T) {
	a, b, pass, first := twoCopies(t)
	onB := addNamed(t, b, "onB")
	overwrite(t, a, b)
	newPass := []byte("another Passphrase 12345!")
	if err := a.changePassphrase(Credential{Passphrase: pass}, newPass, nil); err != nil {
		t.Fatal(err)
	}
	next := reopened(t, a, newPass)
	for _, fp := range []string{first, onB} {
		id, _ := next.identity(fp)
		pub, err := ssh.ParsePublicKey(id.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := next.Sign(pub, []byte("x")); err != nil {
			t.Errorf("%s does not sign: %v", fp, err)
		}
	}
}

func TestMerge_recoveryPhraseChangedLast(t *testing.T) {
	a, b, pass, _ := twoCopies(t)
	phrase := func(v *VaultAgent) []byte {
		m, err := GenerateRecoveryMnemonic()
		if err != nil {
			t.Fatal(err)
		}
		if err := v.setRecovery(Credential{Passphrase: pass}, m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	old := phrase(a)
	time.Sleep(2 * time.Millisecond)
	now := phrase(b)
	if err := a.store.MergeFile(mustRead(t, b)); err != nil {
		t.Fatal(err)
	}
	_ = a.Lock(nil)
	if a.UnlockWithRecovery(old) == nil {
		t.Error("a phrase that was replaced unlocks the vault")
	}
	if err := a.UnlockWithRecovery(now); err != nil {
		t.Error(err)
	}
}

func TestKeyMeta(t *testing.T) {
	a, _, pass := newUnlockedVaultAgent(t)
	fp := addNamed(t, a, "k")
	a.KeyUsed(fp, false)
	if m, _ := a.AllKeyMeta(); !m[fp].LastUsed.IsZero() || !m[fp].UseSince.IsZero() {
		t.Error("use is kept without being asked for")
	}
	a.SetTrackUse(true)
	a.KeyUsed(fp, true)
	tags, notes := []string{"b", "a", "b"}, "line one\nline two"
	if err := a.EditKeyMeta(fp, agent.KeyMetaEdit{Tags: &tags, Notes: &notes}); err != nil {
		t.Fatal(err)
	}
	if err := a.EditKeyMeta("SHA256:nobody", agent.KeyMetaEdit{}); !errors.Is(err, agent.ErrIdentityNotFound) {
		t.Errorf("a key that is not there: %v", err)
	}
	m, err := a.AllKeyMeta()
	if err != nil {
		t.Fatal(err)
	}
	if got := m[fp]; !reflect.DeepEqual(got.Tags, []string{"a", "b"}) || got.Notes != notes || got.LastUsed.IsZero() || got.LastSHA1.IsZero() || got.UseSince.IsZero() {
		t.Errorf("got %+v", got)
	}
	added := m[fp].AddedAt
	// None of it goes, nor does it become new, when the key changes.
	if err := a.setIdentityComment(fp, "renamed"); err != nil {
		t.Fatal(err)
	}
	m, _ = a.AllKeyMeta()
	if !m[fp].AddedAt.Equal(added) || m[fp].Notes != notes || m[fp].LastUsed.IsZero() {
		t.Errorf("got %+v", m[fp])
	}
	// Use that is only in memory is written as the vault locks.
	a.store.mu.Lock()
	a.store.identities[0].LastUsedAt = time.Time{}
	a.store.mu.Unlock()
	a.KeyUsed(fp, false)
	if err := a.Lock(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := a.AllKeyMeta(); !errors.Is(err, agent.ErrVaultLocked) {
		t.Errorf("a locked vault tells: %v", err)
	}
	m, _ = reopened(t, a, pass).AllKeyMeta()
	if m[fp].LastUsed.IsZero() {
		t.Error("last used is not in the file")
	}
}

func TestRotate(t *testing.T) {
	a, _, pass := newUnlockedVaultAgent(t)
	_, host := parityKey(t)
	priv, s := parityKey(t)
	old := fingerprint(s.PublicKey())
	if err := a.Add(sshagent.AddedKey{PrivateKey: priv, Comment: "work", ConfirmBeforeUse: true, ConstraintExtensions: destinationsFor(host.PublicKey())}); err != nil {
		t.Fatal(err)
	}
	if err := a.SetKeyHosts(old, []string{"github.com"}); err != nil {
		t.Fatal(err)
	}
	tags := []string{"corp"}
	if err := a.EditKeyMeta(old, agent.KeyMetaEdit{Tags: &tags}); err != nil {
		t.Fatal(err)
	}
	pemData, _, err := keys.Generate("ed25519", 0, "work (new)")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(pemData)
	if err != nil {
		t.Fatal(err)
	}
	fp := fingerprint(signer.PublicKey())
	if err := a.rotate(rotateRequest{Old: "SHA256:nobody", PEM: pemData, RetireOn: "2030-01-01"}); !errors.Is(err, errKeyNotFound) {
		t.Errorf("a key that is not there: %v", err)
	}
	if err := a.rotate(rotateRequest{Old: old, PEM: pemData, RetireOn: "2030-01-01"}); err != nil {
		t.Fatal(err)
	}
	if err := a.rotate(rotateRequest{Old: old, PEM: pemData, RetireOn: "2030-01-01"}); err == nil {
		t.Error("the same key took its place twice")
	}
	if !a.KeyPolicy(fp).Confirm || !reflect.DeepEqual(a.KeyHosts(fp), []string{"github.com"}) || a.Destinations(fp) == nil {
		t.Error("the new key is less restricted than the old one")
	}
	m, _ := a.AllKeyMeta()
	if !reflect.DeepEqual(m[fp].Tags, tags) || m[fp].RetireOn != "" || m[old].RetireOn != "2030-01-01" || m[old].ReplacedBy != fp {
		t.Errorf("new %+v, old %+v", m[fp], m[old])
	}
	if _, err := a.Sign(signer.PublicKey(), []byte("x")); err != nil {
		t.Errorf("the new key does not sign: %v", err)
	}
	next := reopened(t, a, pass)
	if id, ok := next.identity(fp); !ok || id.Comment != "work (new)" {
		t.Errorf("stored %+v", id)
	}
	if _, err := callOp(t, a, agent.OpRotateKey, []byte(`{"old":"x","retire_on":"soon"}`)); !errors.Is(err, agent.ErrBadRequest) {
		t.Errorf("a date that is none: %v", err)
	}
	if err := a.Lock(nil); err != nil {
		t.Fatal(err)
	}
	if err := a.rotate(rotateRequest{Old: old, PEM: pemData, RetireOn: "2030-01-01"}); !errors.Is(err, errLocked) {
		t.Errorf("locked: %v", err)
	}
}
