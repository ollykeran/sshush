package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/forge"
	"github.com/ollykeran/sshush/internal/style"
	"github.com/spf13/cobra"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// conv is a home with a config, and an agent with two keys.
type conv struct {
	home, socket string
	cfg          string
	vault        bool
	fps          map[string]string // by comment
	pubs         map[string]ssh.PublicKey
}

func newConv(t *testing.T, inVault bool) *conv {
	t.Helper()
	style.SetPlainMode(true)
	t.Cleanup(func() { style.SetPlainMode(false) })
	c := &conv{home: t.TempDir(), vault: inVault, fps: map[string]string{}, pubs: map[string]ssh.PublicKey{}}
	t.Setenv("HOME", c.home)
	t.Setenv("USERPROFILE", c.home)
	t.Setenv("XDG_CONFIG_HOME", "")
	var client sshagent.ExtendedAgent
	if inVault {
		c.socket, _, client = startTestVaultAgent(t, []byte("correct horse battery staple"))
	} else {
		c.socket, client = startTestAgent(t)
	}
	for _, comment := range []string{"work", "home"} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := client.Add(sshagent.AddedKey{PrivateKey: priv, Comment: comment}); err != nil {
			t.Fatal(err)
		}
		p, _ := ssh.NewPublicKey(pub)
		c.fps[comment], c.pubs[comment] = ssh.FingerprintSHA256(p), p
	}
	c.cfg = filepath.Join(c.home, "config.toml")
	text := "[agent]\ntype = 'keys'\nkey_paths = []\nsocket_path = '" + c.socket + "'\n"
	if inVault {
		text = "[agent]\ntype = 'vault'\nsocket_path = '" + c.socket + "'\n[vault]\nvault_path = 'v.json'\n"
	}
	if err := os.WriteFile(c.cfg, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return c
}

// run runs a command as the CLI does, with input typed.
func (c *conv) run(t *testing.T, input string, args ...string) (string, error) {
	t.Helper()
	cfg, err := config.LoadConfig(c.cfg)
	if err != nil {
		t.Fatal(err)
	}
	root := &cobra.Command{Use: "sshush", SilenceErrors: true, SilenceUsage: true}
	root.AddCommand(newHostsCommand(), newSSHConfigCommand(), newKnownHostsCommand(), newGitCommand(),
		newForgeCommand(forge.GitHub, "github"), newCopyIDCommand())
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetIn(strings.NewReader(input))
	root.SetArgs(args)
	root.SetContext(context.WithValue(context.Background(), configKey{}, &cfg))
	err = root.Execute()
	return out.String(), err
}

func (c *conv) must(t *testing.T, args ...string) string {
	t.Helper()
	out, err := c.run(t, "", args...)
	if err != nil {
		t.Fatalf("%q: %v\n%s", args, err, out)
	}
	return out
}

func TestHostsCommand(t *testing.T) {
	for name, inVault := range map[string]bool{"vault": true, "keys": false} {
		t.Run(name, func(t *testing.T) {
			c := newConv(t, inVault)
			if out := c.must(t, "hosts"); strings.Count(out, "every host") != 2 {
				t.Errorf("listed\n%s", out)
			}
			c.must(t, "hosts", "work", "github.com", "*.corp")
			out := c.must(t, "hosts", "work")
			if !strings.Contains(out, "github.com *.corp") || strings.Contains(out, "(config)") == inVault {
				t.Errorf("listed\n%s", out)
			}
			data, _ := os.ReadFile(c.cfg)
			if strings.Contains(string(data), c.fps["work"]) == inVault {
				t.Errorf("the config is\n%s", data)
			}
			for _, bad := range [][]string{{"hosts", "nobody", "h"}, {"hosts", "work", "a b"}, {"hosts", "--all"}, {"hosts", "work", "h", "--all"}} {
				if out, err := c.run(t, "", bad...); err == nil {
					t.Errorf("%q: %s", bad, out)
				}
			}
			c.must(t, "hosts", "work", "--all")
			if out := c.must(t, "hosts"); strings.Count(out, "every host") != 2 {
				t.Errorf("listed\n%s", out)
			}
		})
	}
}

// A rule in the config is the one that is changed, as it is the one that counts.
func TestHostsCommand_ruleInConfig(t *testing.T) {
	c := newConv(t, false)
	data, _ := os.ReadFile(c.cfg)
	if err := os.WriteFile(c.cfg, append(data, "\n[[agent.rules]]\nkey = 'home'\nhosts = ['old']\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := c.must(t, "hosts", "home"); !strings.Contains(out, "old  (config)") {
		t.Errorf("listed %s", out)
	}
	c.must(t, "hosts", "home", "new")
	cfg, err := config.LoadConfig(c.cfg)
	if err != nil || len(cfg.Rules) != 1 || cfg.Rules[0].Key != "home" || !slices.Equal(cfg.Rules[0].Hosts, []string{"new"}) {
		t.Errorf("%+v, %v", cfg.Rules, err)
	}
}

func TestSSHConfigCommand(t *testing.T) {
	c := newConv(t, true)
	path := filepath.Join(c.home, ".ssh", "config")
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	const mine = "Host mine\n    User me\n"
	if err := os.WriteFile(path, []byte(mine), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func() string { data, _ := os.ReadFile(path); return string(data) }
	c.must(t, "hosts", "work", "*.corp")

	out := c.must(t, "ssh-config", "sync", "--dry-run")
	if !strings.Contains(out, "+ Host *.corp") || read() != mine {
		t.Errorf("a dry run: %s\n%s", out, read())
	}
	if _, err := c.run(t, "n\n", "ssh-config", "sync"); err == nil || read() != mine {
		t.Errorf("refused: %v\n%s", err, read())
	}
	if out, err := c.run(t, "y\n", "ssh-config", "sync"); err != nil || !strings.HasPrefix(read(), mine) || !strings.Contains(read(), "\nHost *.corp\n") {
		t.Fatalf("%v %s\n%s", err, out, read())
	}
	pubs, _ := filepath.Glob(filepath.Join(c.home, ".config", "sshush", "pub", "*.pub"))
	if len(pubs) != 1 {
		t.Errorf("wrote %v", pubs)
	}
	c.must(t, "ssh-config", "add", "web", "--host", "10.0.0.1", "--user", "me", "--port", "2222", "--key", "home", "--jump", "bastion", "-y")
	for _, want := range []string{"Host web\n    HostName 10.0.0.1\n    User me\n    Port 2222\n    ProxyJump bastion\n    IdentityFile ~/.config/sshush/pub/", "Host *.corp\n"} {
		if !strings.Contains(read(), want) {
			t.Errorf("no %q in\n%s", want, read())
		}
	}
	for _, bad := range [][]string{{"ssh-config", "add", "a b", "--host", "h", "-y"}, {"ssh-config", "add", "a", "--host", "h\nProxyCommand x", "-y"},
		{"ssh-config", "remove", "-y"}, {"ssh-config", "remove", "other", "-y"}} {
		before := read()
		if out, err := c.run(t, "", bad...); err == nil || read() != before {
			t.Errorf("%q: %s", bad, out)
		}
	}
	c.must(t, "ssh-config", "remove", "web", "-y")
	c.must(t, "hosts", "work", "--all")
	c.must(t, "ssh-config", "sync", "-y")
	if read() != mine {
		t.Errorf("left\n%s", read())
	}
}

func TestSSHConfigSync_lockedVaultChangesNothing(t *testing.T) {
	c := newConv(t, true)
	c.must(t, "hosts", "work", "h")
	c.must(t, "ssh-config", "sync", "-y")
	path := filepath.Join(c.home, ".ssh", "config")
	before, _ := os.ReadFile(path)
	cfg, _ := config.LoadConfig(c.cfg)
	cmd := &cobra.Command{}
	withConfig(cmd, &cfg)
	s, err := openAgentFor(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Lock(nil); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if out, err := c.run(t, "", "ssh-config", "sync", "-y"); err == nil {
		t.Errorf("synced: %s", out)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Errorf("changed to\n%s", after)
	}
}

func TestKnownHostsCommand(t *testing.T) {
	c := newConv(t, false)
	path := filepath.Join(c.home, ".ssh", "known_hosts")
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c.pubs["work"])))
	if err := os.WriteFile(path, []byte("a.example "+key+"\nb.example "+key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := c.must(t, "known-hosts", "list"); strings.Count(out, c.fps["work"]) != 2 {
		t.Errorf("listed %s", out)
	}
	if out := c.must(t, "known-hosts", "list", "B.ex"); !strings.HasPrefix(out, "2  b.example") || strings.Count(out, "\n") != 1 {
		t.Errorf("searched %s", out)
	}
	c.must(t, "known-hosts", "remove", "a.example")
	if data, _ := os.ReadFile(path); string(data) != "b.example "+key+"\n" {
		t.Errorf("left %s", data)
	}
	if _, err := c.run(t, "", "known-hosts", "remove", "a.example"); err == nil {
		t.Error("removed it twice")
	}
}

func TestGitHubCommand(t *testing.T) {
	c := newConv(t, false)
	var ran [][]string
	signedIn := true
	oldRun, oldOpen, oldCopy := forgeRun, openURL, copyPlain
	t.Cleanup(func() { forgeRun, openURL, copyPlain = oldRun, oldOpen, oldCopy })
	opened, copied := "", ""
	openURL = func(u string) error { opened = u; return nil }
	copyPlain = func(s string) error { copied = s; return nil }
	forgeRun = func(_ context.Context, name string, args ...string) (string, error) {
		if !signedIn {
			return "", exec.ErrNotFound
		}
		ran = append(ran, append([]string{name}, args...))
		return "", nil
	}
	c.must(t, "github", "add-key", "work", "--signing")
	if len(ran) != 2 || !slices.Contains(ran[1], "signing") || !slices.Contains(ran[1], "work (sshush)") || opened != "" {
		t.Errorf("ran %q, opened %q", ran, opened)
	}
	signedIn = false
	c.must(t, "github", "add-key", "home")
	if opened != forge.GitHub.URL || copied != forge.Line(c.pubs["home"], "home") {
		t.Errorf("opened %q, copied %q", opened, copied)
	}
	if _, err := c.run(t, "", "github", "add-key"); err == nil {
		t.Error("chose one of two keys")
	}
}

func TestGitSigningCommand(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	c := newConv(t, false)
	global := filepath.Join(c.home, ".gitconfig")
	t.Setenv("GIT_CONFIG_GLOBAL", global)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	const before = "[user]\n\temail = me@example.com\n\tsigningkey = ABCDEF\n"
	if err := os.WriteFile(global, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.run(t, "n\n", "git", "signing", "setup", "--key", "work"); err == nil {
		t.Error("went on")
	}
	if data, _ := os.ReadFile(global); string(data) != before {
		t.Errorf("changed to\n%s", data)
	}
	if out, err := c.run(t, "y\n", "git", "signing", "setup", "--key", "work", "--sign-commits"); err != nil || !strings.Contains(out, "(was ABCDEF)") {
		t.Fatalf("%v\n%s", err, out)
	}
	out := c.must(t, "git", "signing", "status")
	for _, want := range []string{c.fps["work"] + "  loaded", "every commit", "allowed_signers"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
}

func TestAskTrust(t *testing.T) {
	c := newConv(t, false)
	key := c.pubs["work"]
	for input, want := range map[string]bool{"yes\n": true, "no\n": false, "": false, "y\nyes\n": true, c.fps["work"] + "\n": true, c.fps["home"] + "\nno\n": false} {
		got, err := askTrust(bufio.NewReader(strings.NewReader(input)), &bytes.Buffer{}, "h", key)
		if got != want || err != nil {
			t.Errorf("%q: %v, %v", input, got, err)
		}
	}
}

func TestAskServer_cannotDriveTheTerminal(t *testing.T) {
	var out bytes.Buffer
	got, err := askServer(bufio.NewReader(strings.NewReader("123\r\n")), &out, "\x1b[2Jhello\r\nCode: ", true)
	if got != "123" || err != nil || strings.ContainsRune(out.String(), 0x1b) {
		t.Errorf("%q, %v, printed %q", got, err, out.String())
	}
}

func TestPlainError(t *testing.T) {
	style.SetPlainMode(true)
	t.Cleanup(func() { style.SetPlainMode(false) })
	if plainError(nil) != nil {
		t.Error("made an error of none")
	}
	if err := plainError(errors.New("a\x1b[2J")); strings.ContainsRune(err.Error(), 0x1b) {
		t.Errorf("%q", err)
	}
}
