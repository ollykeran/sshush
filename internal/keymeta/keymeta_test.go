package keymeta

import (
	"os"
	"testing"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/secfile"
)

func TestStore(t *testing.T) {
	path := File(t.TempDir())
	s, err := Open(path, true)
	if err != nil {
		t.Fatal(err)
	}
	notes := "n"
	if err := s.EditKeyMeta("SHA256:a", agent.KeyMetaEdit{Notes: &notes}); err != nil {
		t.Fatal(err)
	}
	if private, err := secfile.IsPrivate(path); err != nil || !private {
		t.Errorf("others can read it: %v", err)
	}
	s.KeyUsed("SHA256:a", false)
	s.KeyUsed("SHA256:b", true)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path, true)
	if err != nil {
		t.Fatal(err)
	}
	all, err := s.AllKeyMeta()
	if err != nil {
		t.Fatal(err)
	}
	a, b := all["SHA256:a"], all["SHA256:b"]
	if a.Notes != "n" || a.LastUsed.IsZero() || !a.LastSHA1.IsZero() || b.LastSHA1.IsZero() || a.UseSince.IsZero() || all[""].UseSince.IsZero() {
		t.Errorf("got %+v", all)
	}
}

func TestStore_untracked(t *testing.T) {
	path := File(t.TempDir())
	s, err := Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	s.KeyUsed("SHA256:a", true)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if all, _ := s.AllKeyMeta(); len(all) != 0 {
		t.Errorf("kept %+v", all)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("a file was made for nothing")
	}
}

func TestOpen_damaged(t *testing.T) {
	path := File(t.TempDir())
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, true); err == nil {
		t.Error("a damaged file was opened, to be overwritten")
	}
}
