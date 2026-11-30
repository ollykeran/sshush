package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/cygsock"
	"github.com/ollykeran/sshush/internal/server"
	"github.com/ollykeran/sshush/internal/transport"
	"github.com/ollykeran/sshush/internal/vault"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// These drive the agent with the OpenSSH client's own programs, over a real
// login to a server here.

// openssh finds one of OpenSSH's programs, or skips. On Windows it must be
// Windows' own: Git's cannot use a pipe.
func openssh(t *testing.T, name string) string {
	t.Helper()
	if goruntime.GOOS == "windows" {
		p := filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH", name+".exe")
		if _, err := os.Stat(p); err != nil {
			t.Skipf("no OpenSSH client: %v", err)
		}
		return p
	}
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("no OpenSSH client: %v", err)
	}
	return p
}

type eventLog struct {
	mu     sync.Mutex
	events []agent.Event
}

func (l *eventLog) Record(e agent.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
}
func (l *eventLog) Since(uint64, time.Duration) agent.EventPage { return agent.EventPage{} }
func (l *eventLog) SetLevel(string, agent.Event) bool           { return false }

// signs is the requests to sign that were recorded, and forgets them.
func (l *eventLog) signs() []agent.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []agent.Event
	for _, e := range l.events {
		if e.Op == agent.EventSign {
			out = append(out, e)
		}
	}
	l.events = nil
	return out
}

// serveAgent serves ext as the daemon does, and returns its socket.
func serveAgent(t *testing.T, ext sshagent.ExtendedAgent, opts ...agent.ClientOption) (string, *eventLog) {
	t.Helper()
	var b [6]byte
	_, _ = rand.Read(b[:])
	path := filepath.Join(os.TempDir(), "ss-"+hex.EncodeToString(b[:]))
	if goruntime.GOOS == "windows" {
		path = `\\.\pipe\sshush-test-` + hex.EncodeToString(b[:])
	}
	log := &eventLog{}
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- agent.ListenAndHandle(ctx, path, func(conn net.Conn) {
			agent.ServeClient(ext, conn, agent.ClientOf(conn), log, opts...)
		}, agent.WithReady(func() { close(ready) }))
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); <-done; transport.Remove(path) })
	return path, log
}

// agents is each kind of agent, empty.
func agents(t *testing.T) map[string]sshagent.ExtendedAgent {
	store, err := vault.Open(filepath.Join(t.TempDir(), "vault.json"))
	if err != nil {
		t.Fatal(err)
	}
	pass := []byte("correct horse battery staple")
	if err := vault.Init(store, pass); err != nil {
		t.Fatal(err)
	}
	va := vault.NewVaultAgent(store)
	if err := va.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	return map[string]sshagent.ExtendedAgent{"vault": va, "keys": agent.NewKeysAgent(nil, "", nil)}
}

// authFunc authorizes the keys it says so of.
type authFunc func(ssh.PublicKey) bool

func (f authFunc) Authorized(k ssh.PublicKey) bool { return f(k) }

// trustedCA authorizes what sshd's TrustedUserCAKeys would: certificates from
// ca for principal.
func trustedCA(ca ssh.PublicKey, principal string) authFunc {
	return func(k ssh.PublicKey) bool {
		cert, ok := k.(*ssh.Certificate)
		return ok && cert.CertType == ssh.UserCert && bytes.Equal(cert.SignatureKey.Marshal(), ca.Marshal()) &&
			new(ssh.CertChecker).CheckCert(principal, cert) == nil
	}
}

// host is a server to sign in to.
type host struct {
	addr    string
	hostKey ssh.PublicKey
}

func serveSSH(t *testing.T, auth server.AuthKeySource) host {
	t.Helper()
	keyPath := filepath.Join(t.TempDir(), "host_key")
	if _, err := server.EnsureHostKey(keyPath); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	done := make(chan error, 1)
	s := &server.Server{ListenAddr: "127.0.0.1:0", AuthKeys: auth, HostKeyPath: keyPath, Ready: func() { close(ready) }}
	go func() { done <- s.ListenAndServe() }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close(); <-done })
	return host{s.Addr().String(), signer.PublicKey()}
}

func (h host) knownHost(alias string) string {
	return alias + " " + string(ssh.MarshalAuthorizedKey(h.hostKey))
}

// run runs an OpenSSH program against the agent.
func run(t *testing.T, socket, program string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, openssh(t, program), args...)
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+socket)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// login signs in to h, known as alias, and reports whether that worked.
func login(t *testing.T, socket, knownHosts, alias string, h host) bool {
	t.Helper()
	name, port, _ := net.SplitHostPort(h.addr)
	out, _ := run(t, socket, "ssh", "-F", "none", "-v", "-T", "-n", "-p", port, "-o", "BatchMode=yes", "-o", "HostKeyAlias="+alias,
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+filepath.ToSlash(knownHosts), "-o", "GlobalKnownHostsFile=none",
		"-o", "PreferredAuthentications=publickey", "-o", "IdentityFile=none", "-o", "ConnectTimeout=10", "-l", "alice", name, "exit")
	ok := strings.Contains(out, "Authenticated to ")
	if !ok {
		t.Logf("ssh did not sign in:\n%s", out)
	}
	return ok
}

// newKey writes a key file, as ssh-add takes it.
func newKey(t *testing.T, private any) (path string, pub ssh.PublicKey) {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "test")
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".pub", ssh.MarshalAuthorizedKey(signer.PublicKey()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, signer.PublicKey()
}

func newEd25519(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func requireRun(t *testing.T, socket, program string, args ...string) string {
	t.Helper()
	out, err := run(t, socket, program, args...)
	if err != nil {
		t.Fatalf("%s %q: %v\n%s", program, args, err, out)
	}
	return out
}

// constrain adds the key at path for the host "allowed" only. Windows' own
// ssh-add has no -h, so there it is Git's, over a Cygwin socket.
func constrain(t *testing.T, ext sshagent.ExtendedAgent, socket, known, path string) {
	t.Helper()
	args := []string{"-H", known, "-h", "allowed", path}
	if goruntime.GOOS != "windows" {
		requireRun(t, socket, "ssh-add", args...)
		return
	}
	program := ""
	dirs := []string{filepath.Join(os.Getenv("ProgramFiles"), "Git")}
	if git, err := exec.LookPath("git"); err == nil {
		for d := filepath.Dir(git); d != filepath.Dir(d); d = filepath.Dir(d) {
			dirs = append(dirs, d)
		}
	}
	for _, d := range dirs {
		p := filepath.Join(d, "usr", "bin", "ssh-add.exe")
		if _, err := os.Stat(p); err == nil {
			program = p
			break
		}
	}
	if program == "" {
		t.Skip("no ssh-add with -h")
	}
	sock := filepath.Join(t.TempDir(), "agent.sock")
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- cygsock.Serve(ctx, sock, func(conn net.Conn) {
			agent.ServeClient(ext, conn, agent.Client{Via: agent.ViaCygwin}, nil)
		}, func() { close(ready) })
	}()
	defer func() { cancel(); <-done }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	cmd := exec.Command(program, args...)
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-add %q: %v\n%s", args, err, out)
	}
}

func TestInterop_certificates(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for keyType, private := range map[string]any{"ed25519": newEd25519(t), "rsa": rsaKey} {
		for name, ext := range agents(t) {
			t.Run(name+"/"+keyType, func(t *testing.T) {
				caPath, ca := newKey(t, newEd25519(t))
				path, _ := newKey(t, private)
				requireRun(t, "", "ssh-keygen", "-q", "-s", caPath, "-I", "alice@corp", "-n", "alice", "-V", "+1h", path+".pub")
				socket, _ := serveAgent(t, ext)
				// ssh-add adds the key, then the certificate beside it.
				requireRun(t, socket, "ssh-add", path)
				list, err := ext.List()
				if err != nil || len(list) != 2 {
					t.Fatalf("listed %v, %v; want the key and its certificate", list, err)
				}
				h := serveSSH(t, trustedCA(ca, "alice"))
				known := filepath.Join(t.TempDir(), "known_hosts")
				if err := os.WriteFile(known, []byte(h.knownHost("host")), 0o600); err != nil {
					t.Fatal(err)
				}
				if !login(t, socket, known, "host", h) {
					t.Error("could not sign in with the certificate")
				}
				h = serveSSH(t, trustedCA(ca, "bob"))
				if err := os.WriteFile(known, []byte(h.knownHost("host")), 0o600); err != nil {
					t.Fatal(err)
				}
				if login(t, socket, known, "host", h) {
					t.Error("signed in to a host that takes another principal")
				}
				// Removing the key removes both, and is no error for either.
				requireRun(t, socket, "ssh-add", "-d", path)
				if list, _ := ext.List(); len(list) != 0 {
					t.Errorf("left after ssh-add -d: %v", list)
				}
			})
		}
	}
}

func TestInterop_sessionBind(t *testing.T) {
	for name, ext := range agents(t) {
		t.Run(name, func(t *testing.T) {
			path, pub := newKey(t, newEd25519(t))
			socket, log := serveAgent(t, ext)
			requireRun(t, socket, "ssh-add", path)
			h := serveSSH(t, authFunc(func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), pub.Marshal()) }))
			known := filepath.Join(t.TempDir(), "known_hosts")
			if err := os.WriteFile(known, []byte(h.knownHost("host")), 0o600); err != nil {
				t.Fatal(err)
			}
			if !login(t, socket, known, "host", h) {
				t.Fatal("could not sign in")
			}
			signs := log.signs()
			if len(signs) != 1 || signs[0].Host != ssh.FingerprintSHA256(h.hostKey) || signs[0].Via == agent.ViaForwarded {
				t.Errorf("recorded %+v, want one request for %s", signs, ssh.FingerprintSHA256(h.hostKey))
			}
		})
	}
}

func TestInterop_destinationConstraints(t *testing.T) {
	for name, ext := range agents(t) {
		t.Run(name, func(t *testing.T) {
			path, pub := newKey(t, newEd25519(t))
			ours := authFunc(func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), pub.Marshal()) })
			allowed, other := serveSSH(t, ours), serveSSH(t, ours)
			known := filepath.Join(t.TempDir(), "known_hosts")
			if err := os.WriteFile(known, []byte(allowed.knownHost("allowed")+other.knownHost("other")), 0o600); err != nil {
				t.Fatal(err)
			}
			socket, log := serveAgent(t, ext)
			constrain(t, ext, socket, known, path)
			log.signs()

			if !login(t, socket, known, "allowed", allowed) {
				t.Error("the key was refused at the host it is for")
			}
			if signs := log.signs(); len(signs) != 1 || signs[0].Result != agent.ResultOK {
				t.Errorf("recorded %+v", signs)
			}
			if login(t, socket, known, "other", other) {
				t.Error("the key was used at a host it is not for")
			}
			// Nothing but a login, either.
			s, err := agent.Open(socket)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if _, err := s.Sign(pub, []byte("data")); err == nil {
				t.Error("a constrained key signed with no session bound")
			}
			c, err := s.KeyConstraints()
			if err != nil || !slices.Equal(c[ssh.FingerprintSHA256(pub)], []string{"allowed"}) {
				t.Errorf("constraints = %v, %v", c, err)
			}
			// Adding it again without them does not lift them.
			requireRun(t, socket, "ssh-add", path)
			if login(t, socket, known, "other", other) {
				t.Error("adding the key again lifted its constraints")
			}
		})
	}
}

// ssh binds the connection before it lists the keys, so the agent offers it
// those that are for the host and no others.
func TestInterop_hostRules(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for name, ext := range agents(t) {
		t.Run(name, func(t *testing.T) {
			socket, _ := serveAgent(t, ext)
			comments := map[string]string{}
			rules := map[string][]string{}
			for _, hosts := range []string{"work", "*.example", ""} {
				path, pub := newKey(t, newEd25519(t))
				requireRun(t, socket, "ssh-add", path)
				fp := ssh.FingerprintSHA256(pub)
				comments[fp] = hosts
				if hosts != "" {
					rules[fp] = []string{hosts}
				}
			}
			// The vault keeps them, and for the other they are the config's.
			opts := []agent.ClientOption{}
			if keeper, ok := ext.(agent.HostKeeper); ok {
				for fp, hosts := range rules {
					if err := keeper.SetKeyHosts(fp, hosts); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				opts = append(opts, agent.WithHostRules(func(fp, _ string) ([]string, bool) { h, ok := rules[fp]; return h, ok }))
			}
			socket, _ = serveAgent(t, ext, opts...)
			var mu sync.Mutex
			var offered []string
			h := serveSSH(t, authFunc(func(k ssh.PublicKey) bool {
				mu.Lock()
				defer mu.Unlock()
				offered = append(offered, comments[ssh.FingerprintSHA256(k)])
				return false
			}))
			if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
				t.Fatal(err)
			}
			for alias, want := range map[string][]string{"work": {"", "work"}, "a.example": {"", "*.example"}, "else": {""}} {
				known := filepath.Join(home, ".ssh", "known_hosts")
				if err := os.WriteFile(known, []byte(h.knownHost(alias)), 0o600); err != nil {
					t.Fatal(err)
				}
				offered = nil
				login(t, socket, known, alias, h)
				slices.Sort(offered)
				if got := slices.Compact(offered); !slices.Equal(got, want) {
					t.Errorf("%s was offered %q, want %q", alias, got, want)
				}
			}
		})
	}
}
