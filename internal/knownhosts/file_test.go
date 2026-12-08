package knownhosts

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	xknownhosts "golang.org/x/crypto/ssh/knownhosts"
)

func testKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func lineFor(host string, k ssh.PublicKey) string {
	return host + " " + string(ssh.MarshalAuthorizedKey(k))
}

func TestRemove(t *testing.T) {
	a, b, ca := testKey(t), testKey(t), testKey(t)
	hashed := lineFor(xknownhosts.HashHostname("secret.example"), b)
	data := "# mine\r\n" + lineFor("a.example,10.0.0.1", a) + "broken line\n" + lineFor("[a.example]:2222", b) +
		hashed + lineFor("@cert-authority a.example", ca) + lineFor("*.example", b)
	for host, gone := range map[string]string{
		"a.example":        lineFor("a.example,10.0.0.1", a),
		"10.0.0.1":         lineFor("a.example,10.0.0.1", a),
		"a.example:2222":   lineFor("[a.example]:2222", b),
		"[a.example]:2222": lineFor("[a.example]:2222", b),
		"SECRET.example":   hashed,
		"other.example":    "",
	} {
		path := filepath.Join(t.TempDir(), "known_hosts")
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		removed, err := Remove(path, host)
		if err != nil || (len(removed) == 1) != (gone != "") {
			t.Errorf("%s: removed %v, %v", host, removed, err)
		}
		got, _ := os.ReadFile(path)
		if want := strings.Replace(data, gone, "", 1); string(got) != want {
			t.Errorf("%s: left\n%s\nwant\n%s", host, got, want)
		}
		old, _ := os.ReadFile(path + ".old")
		if gone != "" && string(old) != data {
			t.Errorf("%s: the copy is %q", host, old)
		}
	}
}

func TestRemoveEntry(t *testing.T) {
	a, b := testKey(t), testKey(t)
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte(lineFor("h", a)+lineFor("h", b)), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, _ := List(path)
	// The file changes before the answer comes.
	if err := os.WriteFile(path, []byte("\n"+lineFor("new", a)+lineFor("h", a)+lineFor("h", b)), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := RemoveEntry(path, entries[0]); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if got, _ := os.ReadFile(path); string(got) != "\n"+lineFor("new", a)+lineFor("h", b) {
		t.Errorf("left %q", got)
	}
	if ok, _ := RemoveEntry(path, entries[0]); ok {
		t.Error("removed it twice")
	}
}

func TestRemoveEntries(t *testing.T) {
	a, b, c := testKey(t), testKey(t), testKey(t)
	path := filepath.Join(t.TempDir(), "known_hosts")
	data := lineFor("h", a) + lineFor("h", b) + lineFor("h", a) + lineFor("k", c)
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, _ := List(path)
	gone := []Entry{entries[0], entries[3], {Hosts: []string{"none"}, Key: a}}
	if n, err := RemoveEntries(path, gone); n != 2 || err != nil {
		t.Fatal(n, err)
	}
	// Of two lines alike, one goes for each entry.
	if got, _ := os.ReadFile(path); string(got) != lineFor("h", b)+lineFor("h", a) {
		t.Errorf("left %q", got)
	}
	if old, _ := os.ReadFile(path + ".old"); string(old) != data {
		t.Errorf("kept %q", old)
	}
}

func TestChecker(t *testing.T) {
	a, b, revoked := testKey(t), testKey(t), testKey(t)
	path := filepath.Join(t.TempDir(), "known_hosts")
	data := "not a line\n" + lineFor("known", a) + lineFor(xknownhosts.HashHostname("hashed"), b) + lineFor("@revoked *", revoked)
	if err := os.WriteFile(path, []byte(strings.TrimSuffix(data, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Add(path, "added:2222", a); err != nil {
		t.Fatal(err)
	}
	c, err := NewChecker(path, filepath.Join(t.TempDir(), "missing"))
	if err != nil {
		t.Fatal(err)
	}
	addr := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 22}
	for _, tc := range []struct {
		host string
		key  ssh.PublicKey
		want Verdict
	}{
		{"known:22", a, Known}, {"known:22", b, Changed}, {"hashed:22", b, Known}, {"hashed:22", a, Changed},
		{"new:22", a, Unknown}, {"new:22", revoked, Revoked}, {"added:2222", a, Known}, {"added:22", a, Unknown},
	} {
		if got := c.Check(tc.host, addr, tc.key); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.host, got, tc.want)
		}
	}
	algs := c.Algorithms("known:22")
	if algs[0] != ssh.KeyAlgoED25519 || slices.ContainsFunc(algs, func(a string) bool { return strings.Contains(a, "-cert-") }) {
		t.Errorf("algorithms %v", algs)
	}
}

func TestNamesIn(t *testing.T) {
	a, b := testKey(t), testKey(t)
	data := lineFor("a.example,[b.example]:2222,*.c", a) + lineFor(xknownhosts.HashHostname("h.example"), a) + lineFor("other", b)
	got := namesIn([]byte(data), a, []string{"h.example", "*.example"})
	if want := []string{"a.example", "[b.example]:2222", "h.example"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := namesIn([]byte(data), testKey(t), nil); got != nil {
		t.Errorf("a key that is not there: %v", got)
	}
}
