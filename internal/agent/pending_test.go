package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ollykeran/sshush/internal/keys"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// writeEncryptedKey writes an encrypted OpenSSH key, and returns its path and
// public key.
func writeEncryptedKey(t *testing.T, dir, name, passphrase string) (string, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, name, []byte(passphrase))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	sshPub, _ := ssh.NewPublicKey(pub)
	return path, sshPub
}

func passphrase(p string) keys.PassphraseFunc {
	return func(string) ([]byte, error) { return []byte(p), nil }
}

func TestEncodeDecodePendingKeys(t *testing.T) {
	_, pub := writeEncryptedKey(t, t.TempDir(), "k", "pw")
	in := []PendingKey{
		{Path: "/a", Reason: PendingEncrypted, Detail: "d", Comment: "c", PublicKey: pub, Deferred: true},
		{Path: "/b", Reason: PendingUnreadable, Detail: "no such file"},
	}
	out, err := DecodePendingKeys(EncodePendingKeys(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 || out[0].Fingerprint() != ssh.FingerprintSHA256(pub) || !out[0].Deferred ||
		out[1].PublicKey != nil || out[1].Detail != "no such file" {
		t.Fatalf("round trip = %+v", out)
	}
}

// TestKeysAgent_promptMode is the spec's integration test: an encrypted key
// in key_paths is pending at startup, listed by OpPendingKeys, and once the
// front end decrypts it and adds it, it signs and is no longer pending.
func TestKeysAgent_promptMode(t *testing.T) {
	dir := t.TempDir()
	encPath, encPub := writeEncryptedKey(t, dir, "locked", "pw")
	plainPath := filepath.Join(dir, "plain")
	if err := os.WriteFile(plainPath, mustMarshalKey(t, "plain"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")
	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}

	var log bytes.Buffer
	ext := NewKeysAgent([]string{plainPath, encPath, missing, bad}, EncryptedPrompt, &log)
	s := openSession(t, startServerAgent(t, ext))

	listed, err := s.List()
	if err != nil || len(listed) != 1 {
		t.Fatalf("List = %v, %v; want only the plain key", listed, err)
	}
	pending, err := s.PendingKeys()
	if err != nil {
		t.Fatalf("PendingKeys: %v", err)
	}
	reasons := map[string]string{}
	for _, p := range pending {
		reasons[p.Path] = p.Reason
	}
	if reasons[encPath] != PendingEncrypted || reasons[missing] != PendingUnreadable || reasons[bad] != PendingBadFormat || len(pending) != 3 {
		t.Fatalf("pending = %+v", pending)
	}
	for _, p := range pending {
		if p.Path == encPath && (p.Fingerprint() != ssh.FingerprintSHA256(encPub) || p.Comment != "locked" || p.Deferred) {
			t.Fatalf("encrypted pending = %+v", p)
		}
	}
	if !bytes.Contains(log.Bytes(), []byte("unlock-key")) {
		t.Errorf("log does not say how to unlock: %q", log.String())
	}

	if err := s.AddKeyFromPathWithPassphrase(encPath, passphrase("pw")); err != nil {
		t.Fatalf("add decrypted key: %v", err)
	}
	sig, err := s.Sign(encPub, []byte("data"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := encPub.Verify([]byte("data"), sig); err != nil {
		t.Fatal(err)
	}
	pending, _ = s.PendingKeys()
	if len(pending) != 2 {
		t.Fatalf("after unlock pending = %+v, want the two broken files", pending)
	}

	// While locked the list is not given out.
	if err := s.Lock([]byte("lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PendingKeys(); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("PendingKeys while locked: %v", err)
	}
}

func TestKeysAgent_deferredMode(t *testing.T) {
	dir := t.TempDir()
	encPath, encPub := writeEncryptedKey(t, dir, "deferred", "pw")

	var log bytes.Buffer
	ext := NewKeysAgent([]string{encPath}, EncryptedDeferred, &log)
	s := openSession(t, startServerAgent(t, ext))

	listed, err := s.List()
	if err != nil || len(listed) != 1 || !bytes.Equal(listed[0].Marshal(), encPub.Marshal()) {
		t.Fatalf("List = %v, %v; want the deferred key listed", listed, err)
	}
	// No front end to ask: the sign fails, and the log says why.
	if _, err := s.Sign(encPub, []byte("x")); err == nil {
		t.Fatal("Sign with no unlocker succeeded")
	}
	if !bytes.Contains(log.Bytes(), []byte("needs its passphrase")) {
		t.Errorf("log = %q", log.String())
	}

	// With an unlocker, the first sign decrypts it.
	asked := 0
	ext.SetDeferredUnlocker(func(p PendingKey) (any, error) {
		asked++
		_, _, raw, err := ParseKeyFromPathWithPassphrase(p.Path, passphrase("pw"))
		return raw, err
	})
	for i := 0; i < 2; i++ {
		sig, err := s.Sign(encPub, []byte("x"))
		if err != nil {
			t.Fatalf("Sign %d: %v", i, err)
		}
		if err := encPub.Verify([]byte("x"), sig); err != nil {
			t.Fatal(err)
		}
	}
	if asked != 1 {
		t.Fatalf("unlocker asked %d times, want 1", asked)
	}
	if pending, _ := s.PendingKeys(); len(pending) != 0 {
		t.Fatalf("pending after first use = %+v", pending)
	}
	if listed, _ := s.List(); len(listed) != 1 {
		t.Fatalf("List after unlock = %d keys, want 1 (not listed twice)", len(listed))
	}
}

func TestKeysAgent_rescanPending(t *testing.T) {
	dir := t.TempDir()
	first, _ := writeEncryptedKey(t, dir, "first", "pw")
	second, _ := writeEncryptedKey(t, dir, "second", "pw")
	ext := NewKeysAgent([]string{first}, EncryptedPrompt, nil)
	s := openSession(t, startServerAgent(t, ext))

	if err := s.Add(sshagent.AddedKey{PrivateKey: mustRaw(t, second, "pw"), Comment: "second"}); err != nil {
		t.Fatal(err)
	}
	// The reload drops first and adds second, which is already unlocked.
	if err := s.RescanPending([]string{second, filepath.Join(dir, "gone")}); err != nil {
		t.Fatalf("RescanPending: %v", err)
	}
	pending, _ := s.PendingKeys()
	if len(pending) != 1 || pending[0].Reason != PendingUnreadable {
		t.Fatalf("pending = %+v; want only the missing file", pending)
	}
}

func mustRaw(t *testing.T, path, pass string) any {
	t.Helper()
	_, _, raw, err := ParseKeyFromPathWithPassphrase(path, passphrase(pass))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
