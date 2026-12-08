package knownhosts

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// hostServer serves an SSH handshake with signers on a port of its own until
// the test ends, and lets nobody in.
func hostServer(t *testing.T, signers ...ssh.Signer) string {
	t.Helper()
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, os.ErrPermission }}
	for _, s := range signers {
		cfg.AddHostKey(s)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				_, _, _, _ = ssh.NewServerConn(c, cfg)
			}()
		}
	}()
	return l.Addr().String()
}

func TestScan(t *testing.T) {
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ed, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ssh.NewSignerFromKey(ecPriv)
	if err != nil {
		t.Fatal(err)
	}
	addr := hostServer(t, ed, ec)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	keys, err := Scan(ctx, (&net.Dialer{}).DialContext, addr)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || !bytes.Equal(keys[0].Marshal(), ed.PublicKey().Marshal()) || !bytes.Equal(keys[1].Marshal(), ec.PublicKey().Marshal()) {
		t.Errorf("got %d keys", len(keys))
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().String()
	l.Close()
	if _, err := Scan(ctx, (&net.Dialer{}).DialContext, closed); err == nil {
		t.Error("a closed port gave keys")
	}
}

func TestCompare(t *testing.T) {
	a, b := testKey(t), testKey(t)
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec, _ := ssh.NewPublicKey(&ecPriv.PublicKey)
	entries := Parse([]byte(lineFor("a.example", a) + lineFor("[b.example]:2222", a) + lineFor("@revoked c.example", b)))
	for _, tc := range []struct {
		host string
		key  ssh.PublicKey
		want Verdict
	}{
		{"a.example", a, Known}, {"a.example", b, Changed}, {"a.example", ec, Unknown},
		{"b.example", a, Unknown}, {"[b.example]:2222", a, Known}, {"c.example", b, Revoked}, {"d.example", a, Unknown},
	} {
		if got := Compare(entries, tc.host, tc.key); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.host, got, tc.want)
		}
	}
	if HostName("h:22") != "h" || HostName("h:2222") != "[h]:2222" {
		t.Error(HostName("h:22"), HostName("h:2222"))
	}
}

func TestAppend(t *testing.T) {
	a, b := testKey(t), testKey(t)
	path := filepath.Join(t.TempDir(), "ssh", "known_hosts")
	if err := Append(path, []Entry{{Hosts: []string{"a.example"}, Key: a}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".old"); err == nil {
		t.Error("kept a copy of nothing")
	}
	if err := os.WriteFile(path, bytes.TrimRight(mustRead(t, path), "\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Append(path, []Entry{{Marker: "revoked", Hosts: []string{"*.example", "[c]:2222"}, Key: b, Comment: "old"}}); err != nil {
		t.Fatal(err)
	}
	entries, err := List(path)
	if err != nil || len(entries) != 2 {
		t.Fatalf("%d entries, %v", len(entries), err)
	}
	e := entries[1]
	if e.Marker != "revoked" || strings.Join(e.Hosts, ",") != "*.example,[c]:2222" || e.Comment != "old" || !bytes.Equal(e.Key.Marshal(), b.Marshal()) {
		t.Errorf("%+v", e)
	}
	if old := mustRead(t, path+".old"); len(Parse(old)) != 1 {
		t.Errorf("the copy has %q", old)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestParseLineTakesLongComments(t *testing.T) {
	k := testKey(t)
	line := "@revoked a.example,[b]:2222 " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " the old one"
	e, err := ParseLine([]byte(line))
	if err != nil || e.Marker != "revoked" || e.Comment != "the old one" || len(e.Hosts) != 2 {
		t.Fatalf("%+v, %v", e, err)
	}
	if got := e.Text(); strings.Contains(got, "old") || !strings.HasPrefix(got, "@revoked a.example,[b]:2222 ssh-ed25519 ") {
		t.Error(got)
	}
	if _, err := ParseLine([]byte(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " a b")); err == nil {
		t.Error("took a key without a host")
	}
}
