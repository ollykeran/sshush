package copyid

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	ssh "golang.org/x/crypto/ssh"
)

func TestRemove(t *testing.T) {
	h := serve(t)
	old, other := newSigner(t), newSigner(t)
	line := func(s ssh.Signer) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) }
	dir := filepath.Join(h.home, ".ssh")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "authorized_keys")
	text := "# mine\nno-pty " + line(old) + " a comment\n" + line(other) + " $(x) 'y' \\\n" + line(old) + "\n"
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	o := h.options(t)
	if err := Remove(context.Background(), o, old.PublicKey()); err != nil {
		t.Fatal(err)
	}
	if got, want := h.authorizedKeys(t), "# mine\n"+line(other)+" $(x) 'y' \\\n"; got != want {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}
	if err := Remove(context.Background(), o, old.PublicKey()); !errors.Is(err, ErrAbsent) {
		t.Errorf("a key that is not there: %v", err)
	}
	// The last of them, too.
	if err := Remove(context.Background(), o, other.PublicKey()); err != nil {
		t.Fatal(err)
	}
	if got := h.authorizedKeys(t); got != "# mine\n" {
		t.Errorf("got %q", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Errorf("left %v, %v", entries, err)
	}
}

// It must not sign in with the key it is to remove: that would shut the user
// out.
func TestRemove_notWithTheKeyItself(t *testing.T) {
	h := serve(t)
	old := newSigner(t)
	pub := old.PublicKey()
	h.accepted.Store(&pub)
	o := h.options(t)
	o.Signers = func() ([]ssh.Signer, error) { return []ssh.Signer{old}, nil }
	o.Password = nil
	if err := Remove(context.Background(), o, pub); err == nil {
		t.Fatal("it signed in with the key that is to go")
	}
	if n := h.tries.Load(); n != 0 {
		t.Errorf("it was tried %d times", n)
	}
}
