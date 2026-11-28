//go:build !windows

package tray

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/vaultops"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func pendingState(t *testing.T) (MainState, string, string) {
	t.Helper()
	path, fp := writeKey(t, "locked", "right")
	info, err := keys.ReadPublic(path)
	if err != nil {
		t.Fatal(err)
	}
	s := MainState{
		Managed: true, Reachable: true,
		Backend: agent.Backend{Mode: "keys", SpeaksOps: true},
		Pending: []agent.PendingKey{
			{Path: path, Reason: agent.PendingEncrypted, Comment: "locked", PublicKey: info.PublicKey},
			{Path: "/gone", Reason: agent.PendingUnreadable},
		},
	}
	return s, path, fp
}

func TestPendingKeyIsARowThatUnlocks(t *testing.T) {
	s, path, fp := pendingState(t)
	rows := s.Rows()
	if len(rows) != 1 {
		t.Fatalf("rows = %+v; want only the encrypted key, not the unreadable file", rows)
	}
	r := rows[0]
	if !r.NeedsPassphrase || r.Fingerprint != fp || r.Filepath != path || r.Loaded != vaultops.LoadNo {
		t.Fatalf("row = %+v", r)
	}
	if got := statusLabel(r, false); got != "Needs passphrase" {
		t.Fatalf("status = %q", got)
	}
	a := mainActions(s, &r)
	if !a.UnlockKey || a.Unload || !a.ExportPPK {
		t.Fatalf("actions = %+v", a)
	}
	if loadGlyph(a) != 0xE785 {
		t.Fatal("unlock glyph not used")
	}
}

func TestDeferredKeyIsListedOnceAndUnlocks(t *testing.T) {
	s, path, fp := pendingState(t)
	s.Pending[0].Deferred = true
	pub := s.Pending[0].PublicKey
	s.Keys = []*sshagent.Key{{Format: pub.Type(), Blob: pub.Marshal(), Comment: "locked"}}
	rows := s.Rows()
	if len(rows) != 1 || !rows[0].NeedsPassphrase || rows[0].Fingerprint != fp || rows[0].Filepath != path {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestUnlockKeyAndExportPPK(t *testing.T) {
	kr := sshagent.NewKeyring()
	sock := serveKeyring(t, kr)
	path, fp := writeKey(t, "locked", "right")

	if err := UnlockKey(sock, path, (&asker{answers: []string{"wrong", "right"}}).ask); err != nil {
		t.Fatalf("UnlockKey: %v", err)
	}
	if got := listComments(t, sock); len(got) != 1 {
		t.Fatalf("agent holds %v", got)
	}

	out := filepath.Join(t.TempDir(), "k.ppk")
	if err := ExportPPK(path, path, (&asker{answers: []string{"right"}}).ask, []byte("new-pass")); err == nil {
		t.Fatal("exported over the key itself")
	}
	if err := ExportPPK(path, out, (&asker{answers: []string{"right"}}).ask, []byte("new-pass")); err != nil {
		t.Fatalf("ExportPPK: %v", err)
	}
	_, raw, signer, err := keys.LoadWithPassphrase(out, func(string) ([]byte, error) { return []byte("new-pass"), nil })
	if err != nil {
		t.Fatal(err)
	}
	if ssh.FingerprintSHA256(signer.PublicKey()) != fp {
		t.Fatal("exported a different key")
	}
	if _, ok := raw.(ed25519.PrivateKey); !ok {
		t.Fatalf("raw is %T", raw)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatal(err)
	}
}
