package hostrules

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/config"
	ssh "golang.org/x/crypto/ssh"
)

func newKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	raw, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// The agent goes by the file as it is, with no restart.
func TestFollow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	tick := time.Now()
	write := func(rules string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("[agent]\ntype = 'keys'\nkey_paths = []\nsocket_path = '/s'\n"+rules), 0o600); err != nil {
			t.Fatal(err)
		}
		tick = tick.Add(time.Second)
		if err := os.Chtimes(path, tick, tick); err != nil {
			t.Fatal(err)
		}
	}
	write("[[agent.rules]]\nkey = 'work'\nhosts = ['a']\n")
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	rules := Follow(cfg)
	want := func(want string) {
		t.Helper()
		hosts, ok := rules("SHA256:x", "work")
		if got := strings.Join(hosts, " "); got != want || ok != (want != "") {
			t.Errorf("got %q, %v, want %q", got, ok, want)
		}
	}
	want("a")
	write("[[agent.rules]]\nkey = 'SHA256:x'\nhosts = ['b']\n[[agent.rules]]\nkey = 'work'\nhosts = ['c']\n")
	want("b")
	write("not toml")
	want("b") // as it was
	write("")
	want("")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	want("")
}

func TestResolved_namesAFile(t *testing.T) {
	pub := newKey(t)
	path := filepath.Join(t.TempDir(), "id.pub")
	if err := os.WriteFile(path, ssh.MarshalAuthorizedKey(pub), 0o600); err != nil {
		t.Fatal(err)
	}
	// A key's file is named without .pub, and its public half read from there.
	key := strings.TrimSuffix(path, ".pub")
	if err := os.WriteFile(key, []byte("not readable without its passphrase"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"work", "SHA256:a/b", "/no/such/file"} {
		if got := resolved([]config.KeyRule{{Key: name}}); got[0].Key != name {
			t.Errorf("%s became %s", name, got[0].Key)
		}
	}
}

func TestFind(t *testing.T) {
	a, b, c := Key{Public: newKey(t), Comment: "a"}, Key{Public: newKey(t), Comment: "same"}, Key{Public: newKey(t), Comment: "same"}
	list := []Key{a, b, c}
	for name, want := range map[string]Key{"a": a, b.Fingerprint(): b} {
		if got, err := Find(list, name); err != nil || got.Fingerprint() != want.Fingerprint() {
			t.Errorf("%s: %v, %v", name, got.Comment, err)
		}
	}
	for _, name := range []string{"", "same", "none"} {
		if got, err := Find(list, name); err == nil {
			t.Errorf("%q: %v", name, got.Comment)
		}
	}
	if got, err := Find(list[:1], ""); err != nil || got.Comment != "a" {
		t.Errorf("the only one: %v, %v", got.Comment, err)
	}
}
