package keyimport

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/ollykeran/sshush/internal/keys"
	ssh "golang.org/x/crypto/ssh"
)

func TestFileName(t *testing.T) {
	cases := map[string]string{
		"me@laptop":          "me_laptop",
		"work key/../../etc": "work_key....etc",
		"":                   "id_ed25519",
		"@@@":                "id_ed25519",
	}
	for in, want := range cases {
		if got := FileName(in, ssh.KeyAlgoED25519); got != want {
			t.Errorf("FileName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestToFile(t *testing.T) {
	dir := t.TempDir()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	first, err := ToFile(dir, priv, "me@host", []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := ToFile(dir, priv, "me@host", nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.Where != filepath.Join(dir, "me_host") || second.Where != filepath.Join(dir, "me_host-2") {
		t.Fatalf("paths = %s, %s", first.Where, second.Where)
	}
	info, err := keys.ReadPublic(first.Where)
	if err != nil || !info.Encrypted || ssh.FingerprintSHA256(info.PublicKey) != first.Fingerprint {
		t.Fatalf("ReadPublic = %+v, %v", info, err)
	}
	if _, err := os.Stat(second.Where + ".pub"); err != nil {
		t.Fatal(err)
	}
}
