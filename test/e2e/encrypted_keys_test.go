package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/agent"
	ssh "golang.org/x/crypto/ssh"
)

// TestE2E_EncryptedKeyInKeyPaths runs the real binaries: an encrypted key in
// key_paths is waiting after 'sshush start' (no terminal, so no prompt),
// 'sshush unlock-key' takes its passphrase on stdin, and the agent then signs
// with it.
func TestE2E_EncryptedKeyInKeyPaths(t *testing.T) {
	dir := e2eWorkDir(t)
	socketPath := filepath.Join(dir, "agent.sock")

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "e2e-encrypted", []byte("e2e-pass"))
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "id_encrypted")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	sshPub, _ := ssh.NewPublicKey(pub)

	binDir := buildBins(t)
	configPath := writeE2EConfig(t, dir, socketPath, "", []string{keyPath})

	_, stderr, code := runSSHush(t, binDir, configPath, dir, nil, "start")
	if code != 0 {
		t.Fatalf("start: exit %d\nstderr: %s", code, stderr)
	}
	t.Cleanup(func() { runSSHush(t, binDir, configPath, dir, nil, "stop") })
	if !strings.Contains(stderr, "id_encrypted") || !strings.Contains(stderr, "unlock-key") {
		t.Errorf("start should say the key is waiting and how to unlock it; got:\n%s", stderr)
	}

	stdout, stderr, code := runSSHush(t, binDir, configPath, dir, nil, "unlock-key")
	if code != 0 || !strings.Contains(stdout, "needs its passphrase") {
		t.Fatalf("unlock-key (list): exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}

	stdout, stderr, code = runSSHush(t, binDir, configPath, dir, strings.NewReader("wrong\ne2e-pass\n"), "unlock-key", "id_encrypted")
	if code != 0 {
		t.Fatalf("unlock-key: exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "unlocked id_encrypted") {
		t.Errorf("unlock-key output: %s", stdout)
	}

	s, err := agent.Open(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sig, err := s.Sign(sshPub, []byte("e2e"))
	if err != nil {
		t.Fatalf("sign after unlock: %v", err)
	}
	if err := sshPub.Verify([]byte("e2e"), sig); err != nil {
		t.Fatal(err)
	}
	pending, err := s.PendingKeys()
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending after unlock = %+v, %v", pending, err)
	}
}
