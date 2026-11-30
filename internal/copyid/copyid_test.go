package copyid

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	gliderlabs "github.com/gliderlabs/ssh"
	"github.com/ollykeran/sshush/internal/knownhosts"
	"github.com/ollykeran/sshush/internal/server"
	ssh "golang.org/x/crypto/ssh"
)

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// findSh is a POSIX shell: on Windows, the one that comes with Git.
func findSh(t *testing.T) string {
	t.Helper()
	if goruntime.GOOS != "windows" {
		return "sh"
	}
	if git, err := exec.LookPath("git"); err == nil {
		for d := filepath.Dir(git); d != filepath.Dir(d); d = filepath.Dir(d) {
			if p := filepath.Join(d, "usr", "bin", "sh.exe"); fileExists(p) {
				return p
			}
			if p := filepath.Join(d, "Git", "usr", "bin", "sh.exe"); fileExists(p) {
				return p
			}
		}
	}
	if p := `C:\Program Files\Git\usr\bin\sh.exe`; fileExists(p) {
		return p
	}
	t.Skip("no POSIX shell")
	return ""
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// host is a server whose users have home as theirs, and who sign in with the
// password "secret" or with one of accepted.
type host struct {
	home     string
	accepted atomic.Pointer[ssh.PublicKey]
	target   Target
	hostKey  ssh.PublicKey
	tries    atomic.Int32
}

func serve(t *testing.T) *host {
	t.Helper()
	sh := findSh(t)
	h := &host{home: t.TempDir()}
	signer := newSigner(t)
	h.hostKey = signer.PublicKey()
	srv := &gliderlabs.Server{
		Handler: func(s gliderlabs.Session) {
			cmd := exec.Command(sh, "-c", s.RawCommand())
			cmd.Env = append(os.Environ(), "HOME="+filepath.ToSlash(h.home), "PATH="+filepath.Dir(sh)+string(os.PathListSeparator)+os.Getenv("PATH"))
			cmd.Stdin, cmd.Stdout, cmd.Stderr = s, s, s.Stderr()
			if err := cmd.Run(); err != nil {
				_ = s.Exit(1)
			}
		},
		PasswordHandler: func(_ gliderlabs.Context, p string) bool { return p == "secret" },
		PublicKeyHandler: func(_ gliderlabs.Context, k gliderlabs.PublicKey) bool {
			h.tries.Add(1)
			a := h.accepted.Load()
			return a != nil && bytes.Equal((*a).Marshal(), k.Marshal())
		},
	}
	srv.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = srv.Serve(ln); close(done) }()
	// Close closes only a listener that Serve has got to.
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close(); <-done })
	h.target = Target{User: "alice", Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}
	return h
}

func (h *host) options(t *testing.T) Options {
	return Options{
		Target:     h.target,
		Password:   func() (string, error) { return "secret", nil },
		Trust:      func(string, ssh.PublicKey) (bool, error) { return true, nil },
		KnownHosts: []string{filepath.Join(t.TempDir(), "known_hosts")},
	}
}

func (h *host) authorizedKeys(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(h.home, ".ssh", "authorized_keys"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func copyKey(t *testing.T, o Options, pub ssh.PublicKey, want Result) {
	t.Helper()
	got, err := Copy(context.Background(), o, pub, "a comment; $(rm -rf /) 'x'\nssh-ed25519 AAAA evil")
	if err != nil || got != want {
		t.Fatalf("got %v, %v, want %v", got, err, want)
	}
}

func TestCopy(t *testing.T) {
	h := serve(t)
	o := h.options(t)
	pub, other := newSigner(t).PublicKey(), newSigner(t).PublicKey()
	dir := filepath.Join(h.home, ".ssh")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	line := func(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }
	// One that is commented out is not let in, and the file does not end in a
	// new line.
	before := "#" + line(pub) + "\nno-pty " + line(other)
	if err := os.WriteFile(filepath.Join(dir, "authorized_keys"), []byte(before), 0o644); err != nil {
		t.Fatal(err)
	}
	copyKey(t, o, pub, Added)
	want := before + "\n" + line(pub) + " a comment; $(rm -rf /) 'x' ssh-ed25519 AAAA evil\n"
	if got := h.authorizedKeys(t); got != want {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
	copyKey(t, o, pub, Present)
	copyKey(t, o, other, Present)
	if got := h.authorizedKeys(t); got != want {
		t.Errorf("a second time changed it to\n%s", got)
	}
	if goruntime.GOOS == "windows" {
		return
	}
	for name, mode := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, "authorized_keys"): 0o600} {
		if fi, err := os.Stat(name); err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v, want %v", name, fi.Mode(), mode)
		}
	}
}

func TestCopy_makesTheFile(t *testing.T) {
	h := serve(t)
	pub := newSigner(t).PublicKey()
	copyKey(t, h.options(t), pub, Added)
	if got := h.authorizedKeys(t); !strings.HasPrefix(got, "ssh-ed25519 ") || strings.Count(got, "\n") != 1 {
		t.Errorf("wrote %q", got)
	}
}

func TestCopy_agentFirst(t *testing.T) {
	h := serve(t)
	o := h.options(t)
	mine := newSigner(t)
	pub := mine.PublicKey()
	h.accepted.Store(&pub)
	o.Password = func() (string, error) { t.Error("asked for the password"); return "", errors.New("no") }
	o.Signers = func() ([]ssh.Signer, error) { return []ssh.Signer{newSigner(t), mine}, nil }
	copyKey(t, o, newSigner(t).PublicKey(), Added)

	// Many keys that are not taken leave tries for the password.
	h.accepted.Store(nil)
	h.tries.Store(0)
	o.Password = func() (string, error) { return "secret", nil }
	var many []ssh.Signer
	for range 10 {
		many = append(many, newSigner(t))
	}
	o.Signers = func() ([]ssh.Signer, error) { return many, nil }
	copyKey(t, o, newSigner(t).PublicKey(), Added)
	if n := h.tries.Load(); n > maxSignerTries {
		t.Errorf("tried %d keys", n)
	}
}

func TestCopy_hostKey(t *testing.T) {
	h := serve(t)
	pub := newSigner(t).PublicKey()
	ctx := context.Background()
	asked := 0
	o := h.options(t)
	o.Signers = func() ([]ssh.Signer, error) { return []ssh.Signer{newSigner(t)}, nil }
	yes := false
	o.Trust = func(name string, key ssh.PublicKey) (bool, error) {
		asked++
		if !bytes.Equal(key.Marshal(), h.hostKey.Marshal()) {
			t.Error("asked about another key")
		}
		return yes, nil
	}
	if _, err := Copy(ctx, o, pub, ""); !errors.Is(err, ErrNotTrusted) || asked != 1 {
		t.Fatalf("not trusted: %v, asked %d times", err, asked)
	}
	if entries, _ := knownhosts.List(o.KnownHosts[0]); len(entries) != 0 {
		t.Error("recorded the key")
	}
	yes = true
	for range 2 {
		if _, err := Copy(ctx, o, pub, ""); err != nil {
			t.Fatal(err)
		}
	}
	if entries, _ := knownhosts.List(o.KnownHosts[0]); asked != 2 || len(entries) != 1 {
		t.Errorf("asked %d times, recorded %d", asked, len(entries))
	}
	// Another key than the one recorded, whatever the user would say. Nothing
	// is told to a host that shows it.
	evil := filepath.Join(t.TempDir(), "known_hosts")
	if err := knownhosts.Add(evil, "127.0.0.1:"+strconv.Itoa(h.target.Port), newSigner(t).PublicKey()); err != nil {
		t.Fatal(err)
	}
	o.KnownHosts = []string{evil}
	o.Password = func() (string, error) { t.Error("gave the password away"); return "secret", nil }
	if _, err := Copy(ctx, o, pub, ""); err == nil || !strings.Contains(err.Error(), "known_hosts") || asked != 2 {
		t.Errorf("a changed key: %v", err)
	}
}

func TestCopy_wrongPassword(t *testing.T) {
	h := serve(t)
	o := h.options(t)
	o.Password = func() (string, error) { return "wrong", nil }
	if _, err := Copy(context.Background(), o, newSigner(t).PublicKey(), ""); err == nil || !strings.Contains(err.Error(), "did not let you in") {
		t.Error(err)
	}
}

// Against sshush's own server, which runs commands only on Unix.
func TestCopy_toSSHushServer(t *testing.T) {
	if goruntime.GOOS == "windows" {
		t.Skip("sessions are not supported on Windows")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	mine := newSigner(t)
	ready, done := make(chan struct{}), make(chan error, 1)
	s := &server.Server{ListenAddr: "127.0.0.1:0", AuthKeys: authorized{mine.PublicKey()}, Shell: "sh",
		HostKeyPath: filepath.Join(t.TempDir(), "host_key"), Ready: func() { close(ready) }}
	go func() { done <- s.ListenAndServe() }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close(); <-done })
	h := &host{home: home, target: Target{User: "alice", Host: "127.0.0.1", Port: s.Addr().(*net.TCPAddr).Port}}
	o := h.options(t)
	o.Signers = func() ([]ssh.Signer, error) { return []ssh.Signer{mine}, nil }
	pub := newSigner(t).PublicKey()
	copyKey(t, o, pub, Added)
	copyKey(t, o, pub, Present)
	for name, mode := range map[string]os.FileMode{".ssh": 0o700, ".ssh/authorized_keys": 0o600} {
		if fi, err := os.Stat(filepath.Join(home, name)); err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v, %v, want %v", name, fi, err, mode)
		}
	}
}

type authorized struct{ key ssh.PublicKey }

func (a authorized) Authorized(k ssh.PublicKey) bool {
	return bytes.Equal(a.key.Marshal(), k.Marshal())
}

func TestParseTarget(t *testing.T) {
	for s, want := range map[string]Target{
		"host":             {Host: "host"},
		"me@host":          {User: "me", Host: "host"},
		"me@host:2222":     {User: "me", Host: "host", Port: 2222},
		"me@dom@host":      {User: "me@dom", Host: "host"},
		"me@[::1]:22":      {User: "me", Host: "::1", Port: 22},
		"me@::1":           {User: "me", Host: "::1"},
		"me@fe80::1%eth0":  {User: "me", Host: "fe80::1%eth0"},
		"me@host.example.": {User: "me", Host: "host.example."},
	} {
		if got, err := ParseTarget(s); err != nil || got != want {
			t.Errorf("%s: %+v, %v", s, got, err)
		}
	}
	for _, bad := range []string{"", "me@", "-oProxyCommand=x", "me@-x", "me@h:0", "me@h:x", "-l@h", "a b@h", "me@h;x", "me@h\"", "'@h"} {
		if got, err := ParseTarget(bad); err == nil {
			t.Errorf("%q: %+v", bad, got)
		}
	}
}

func TestResolve(t *testing.T) {
	got, err := Resolve(Target{Host: "web"}, "user bob\r\nhostname 10.0.0.1\r\nport 2222\r\nhostkeyalias web.corp\r\n")
	if want := (Target{"bob", "10.0.0.1", 2222, "web.corp"}); err != nil || got != want {
		t.Errorf("%+v, %v", got, err)
	}
	got, err = Resolve(Target{User: "me", Host: "web", Port: 23}, "user bob\nport 2222\n")
	if want := (Target{User: "me", Host: "web", Port: 23}); err != nil || got != want {
		t.Errorf("what was asked for comes first: %+v, %v", got, err)
	}
	got, err = Resolve(Target{Host: "web"}, "")
	if err != nil || got.Port != 22 || got.User == "" || strings.Contains(got.User, `\`) {
		t.Errorf("with no ssh: %+v, %v", got, err)
	}
	if _, err = Resolve(Target{Host: "web"}, "proxyjump bastion\n"); !errors.Is(err, errProxied) {
		t.Errorf("through another host: %v", err)
	}
}
