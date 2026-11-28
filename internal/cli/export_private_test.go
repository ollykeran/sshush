package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/keys"
	ssh "golang.org/x/crypto/ssh"
)

func TestRunExportPrivate_ppkAndBack(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := writeTestKey(t, dir, "id_ed25519", "export-ppk")
	_, _, want, err := keys.LoadKeyMaterial(src)
	if err != nil {
		t.Fatal(err)
	}

	ppkPath := filepath.Join(dir, "out.ppk")
	if err := runExportPrivate(src, ppkPath, exportPPK, true); err != nil {
		t.Fatalf("export ppk: %v", err)
	}
	back := filepath.Join(dir, "back")
	if err := runExportPrivate(ppkPath, back, exportOpenSSH, true); err != nil {
		t.Fatalf("export ppk back to openssh: %v", err)
	}
	for _, p := range []string{ppkPath, back} {
		parsed, _, signer, err := keys.LoadKeyMaterial(p)
		if err != nil {
			t.Fatalf("load %s: %v", p, err)
		}
		if ssh.FingerprintSHA256(signer.PublicKey()) != ssh.FingerprintSHA256(want.PublicKey()) || parsed.Comment != "export-ppk" {
			t.Fatalf("%s holds %s %q", p, ssh.FingerprintSHA256(signer.PublicKey()), parsed.Comment)
		}
	}
	// It never overwrites.
	if err := runExportPrivate(src, ppkPath, exportPPK, true); err == nil {
		t.Fatal("export over an existing file succeeded")
	}
	// A private key is not written to the terminal.
	if err := runExportPrivate(src, "", exportPPK, true); err == nil {
		t.Fatal("export without --output succeeded")
	}
	if _, err := os.Stat(back); err != nil {
		t.Fatal(err)
	}
}

func TestMatchPending(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := writeTestKey(t, dir, "id_work", "work@laptop")
	pub, _, _, err := agent.ParseKeyFromPath(path)
	if err != nil {
		t.Fatal(err)
	}
	pending := []agent.PendingKey{
		{Path: path, Reason: agent.PendingEncrypted, Comment: "work@laptop", PublicKey: pub},
		{Path: filepath.Join(dir, "other"), Reason: agent.PendingEncrypted, Comment: "other"},
	}
	for _, arg := range []string{"work@laptop", "id_work", path, ssh.FingerprintSHA256(pub)} {
		got, err := matchPending(pending, arg)
		if err != nil || got.Path != path {
			t.Errorf("matchPending(%q) = %+v, %v", arg, got, err)
		}
	}
	if _, err := matchPending(pending, "nobody"); err == nil {
		t.Error("matchPending(nobody) found a key")
	}
}
