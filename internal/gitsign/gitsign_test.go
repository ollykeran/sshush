package gitsign

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/audit"
	"github.com/ollykeran/sshush/internal/transport"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// machine gives the test a home, with git's settings in it, of its own.
func machine(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	home := t.TempDir()
	for k, v := range map[string]string{"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": "",
		"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": filepath.Join(home, ".gitconfig"),
		"GIT_DIR": "", "GIT_WORK_TREE": "", "GIT_INDEX_FILE": ""} {
		t.Setenv(k, v)
		if v == "" {
			_ = os.Unsetenv(k) // put back after the test
		}
	}
	dir := filepath.Join(home, "work")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	return home
}

func git(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %q: %v\n%s", args, err, out)
	}
	return string(out)
}

func TestPlan(t *testing.T) {
	home := machine(t)
	ctx := context.Background()
	raw, _, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(raw)
	o := Options{Key: key, Program: "C:/x/sshush-sign.exe", Commits: true}
	if _, err := MakePlan(ctx, LocalGit, o); err == nil {
		t.Error("made a plan with no email")
	}
	git(t, "config", "--global", "user.email", "me@example.com")
	git(t, "config", "--global", "gpg.format", "openpgp")
	p, err := MakePlan(ctx, LocalGit, o)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Replaces() || len(p.Changes()) != 5 || p.Line == "" {
		t.Errorf("%+v", p)
	}
	if git(t, "config", "--global", "gpg.format") != "openpgp\n" {
		t.Error("planning changed something")
	}
	if err := p.Apply(ctx, LocalGit); err != nil {
		t.Fatal(err)
	}
	s, err := Look(ctx, LocalGit)
	if err != nil || s.Format != "ssh" || !s.Allowed || !s.Commits || s.Program != o.Program || string(s.Key.Marshal()) != string(key.Marshal()) {
		t.Errorf("%+v, %v", s, err)
	}
	if _, err := os.Stat(filepath.Join(home, ".config", "git", "allowed_signers")); err != nil {
		t.Error(err)
	}
	p, err = MakePlan(ctx, LocalGit, o)
	if err != nil || len(p.Changes()) != 0 || p.Line != "" {
		t.Errorf("a second time: %+v, %v", p, err)
	}

	// A file of the user's own is added to, and stays the one that is used.
	own := filepath.Join(home, "signers")
	if err := os.WriteFile(own, []byte("# mine\r\nyou@example.com ssh-ed25519 AAAA"), 0o600); err != nil {
		t.Fatal(err)
	}
	git(t, "config", "--global", "gpg.ssh.allowedSignersFile", "~/signers")
	if p, err = MakePlan(ctx, LocalGit, o); err != nil {
		t.Fatal(err)
	}
	if err := p.Apply(ctx, LocalGit); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(own)
	if !strings.HasPrefix(string(got), "# mine\r\nyou@example.com ssh-ed25519 AAAA\r\nme@example.com namespaces=\"git\" ssh-ed25519 ") {
		t.Errorf("signers are\n%s", got)
	}
	if v := git(t, "config", "--global", "gpg.ssh.allowedSignersFile"); v != "~/signers\n" {
		t.Errorf("the file is now %s", v)
	}

	o.Local = true
	if _, err := MakePlan(ctx, LocalGit, o); err == nil {
		t.Error("made a plan for a repository outside one")
	}
}

// buildSign builds sshush-sign.
func buildSign(t *testing.T, program string) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), program)
	if goruntime.GOOS == "windows" {
		exe += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", exe, "github.com/ollykeran/sshush/cmd/"+program).CombinedOutput(); err != nil {
		t.Skipf("cannot build sshush-sign: %v\n%s", err, out)
	}
	return filepath.ToSlash(exe)
}

// serve serves the agent as the daemon does, and points sshush's config at it.
func serve(t *testing.T, ext sshagent.ExtendedAgent, home string) *audit.Log {
	t.Helper()
	var b [6]byte
	_, _ = rand.Read(b[:])
	socket := filepath.Join(os.TempDir(), "ss-"+hex.EncodeToString(b[:]))
	if goruntime.GOOS == "windows" {
		socket = `\\.\pipe\sshush-test-` + hex.EncodeToString(b[:])
	}
	log := audit.New(audit.Options{}, os.Stderr)
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- agent.ListenAndHandle(ctx, socket, func(conn net.Conn) {
			agent.ServeClient(ext, conn, agent.ClientOf(conn), log)
		}, agent.WithReady(func() { close(ready) }))
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); <-done; transport.Remove(socket) })
	cfg := filepath.Join(home, ".config", "sshush", "config.toml")
	if err := os.MkdirAll(filepath.Dir(cfg), 0o700); err != nil {
		t.Fatal(err)
	}
	text := "[agent]\ntype = 'external'\nsocket_path = '" + socket + "'\n"
	if err := os.WriteFile(cfg, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSH_AUTH_SOCK", "/nowhere")
	t.Setenv("SSHUSH_CONFIG", cfg)
	return log
}

// sshush itself signs too, for a Store package.
func TestSignedCommit(t *testing.T) {
	for _, program := range []string{"sshush-sign", "sshush"} {
		t.Run(program, func(t *testing.T) { testSignedCommit(t, program) })
	}
}

func testSignedCommit(t *testing.T, program string) {
	exe := buildSign(t, program) // before the home moves, and Go's cache with it
	home := machine(t)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	k := agent.NewKeysAgent(nil, "", nil)
	log := serve(t, k, home)
	git(t, "config", "--global", "user.email", "me@example.com")
	git(t, "config", "--global", "user.name", "Me")
	git(t, "init", "-q", ".")
	// One in the repository has no say in which agent is asked.
	if err := os.WriteFile("config.toml", []byte("[agent]\ntype='external'\nsocket_path='/evil'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, priv := range map[string]any{"ed25519": ed, "rsa": rsaKey} {
		signer, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		p, err := MakePlan(context.Background(), LocalGit, Options{Key: signer.PublicKey(), Local: true, Program: exe})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Apply(context.Background(), LocalGit); err != nil {
			t.Fatal(err)
		}
		// Not without the key.
		out, err := exec.Command("git", "commit", "-q", "--allow-empty", "-S", "-m", "x").CombinedOutput()
		if err == nil || !strings.Contains(string(out), ssh.FingerprintSHA256(signer.PublicKey())) {
			t.Errorf("%s: without the key: %v\n%s", name, err, out)
		}
		if err := k.Add(sshagent.AddedKey{PrivateKey: priv, Comment: name}); err != nil {
			t.Fatal(err)
		}
		git(t, "commit", "-q", "--allow-empty", "-S", "-m", name)
		if shown := git(t, "log", "-1", "--show-signature", "--format=%G?"); !strings.Contains(shown, "Good \"git\" signature for me@example.com") ||
			!strings.Contains(shown, "\nG") {
			t.Errorf("%s: %s", name, shown)
		}
		git(t, "tag", "-s", "-m", "x", name)
		git(t, "tag", "-v", name)
		last := agent.Event{}
		for _, e := range log.Since(0, 0).Events {
			if e.Op == agent.EventSign {
				last = e
			}
		}
		if last.Detail != "sshsig:git" || last.KeyComment != name {
			t.Errorf("recorded %+v", last)
		}
	}
	// Changed after it was signed, it is not good.
	raw := git(t, "cat-file", "commit", "HEAD")
	cmd := exec.Command("git", "hash-object", "-t", "commit", "-w", "--stdin")
	cmd.Stdin = strings.NewReader(strings.Replace(raw, "Me <", "Eve <", 1))
	forged, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if shown := strings.TrimSpace(git(t, "log", "-1", "--format=%G?", strings.TrimSpace(string(forged)))); shown != "B" {
		t.Errorf("the forged commit's signature is %q", shown)
	}
	// No other namespace, and nothing but a message.
	file := filepath.Join(home, "msg")
	for path, text := range map[string]string{file: "hello", file + ".key": string(ssh.MarshalAuthorizedKey(mustPublic(t, ed)))} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, ns := range []string{"file", ""} {
		out, err := exec.Command(exe, "-Y", "sign", "-n", ns, "-f", file+".key", file).CombinedOutput()
		if err == nil {
			t.Errorf("signed for %q: %s", ns, out)
		}
	}
	if _, err := os.Stat(file + ".sig"); err == nil {
		t.Error("left a signature")
	}
}

func mustPublic(t *testing.T, priv any) ssh.PublicKey {
	t.Helper()
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s.PublicKey()
}

func TestProgram_inAPackage(t *testing.T) {
	if goruntime.GOOS != "windows" {
		t.Skip("Windows only")
	}
	local := t.TempDir()
	t.Setenv("LOCALAPPDATA", local)
	alias := filepath.Join(local, "Microsoft", "WindowsApps", "sshush.exe")
	if err := os.MkdirAll(filepath.Dir(alias), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(alias, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := executable
	t.Cleanup(func() { executable = old })
	executable = func() (string, error) { return `C:\Program Files\WindowsApps\x_1.0_x64__y\sshush-tray.exe`, nil }
	if got := Program(); got != filepath.ToSlash(alias) {
		t.Errorf("got %s, want %s", got, alias)
	}
}
