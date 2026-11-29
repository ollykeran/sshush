package sshconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	ssh "golang.org/x/crypto/ssh"
)

func testKey(t *testing.T) ssh.PublicKey {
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

// home makes a home directory of its own for the test.
func home(t *testing.T) string {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	return dir
}

const mine = "# my own\nHost a\n    User me\n\tPort 2\n"

func TestBlock(t *testing.T) {
	pub := testKey(t)
	rules := func(hosts ...string) func(string) (string, error) {
		return func(s string) (string, error) { return SetRules(s, []Rule{{pub, "wo\nrk", hosts}}) }
	}
	apply := func(text string, f func(string) (string, error)) string {
		t.Helper()
		got, err := f(text)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	one := apply(mine, rules("github.com", "*.corp"))
	want := mine + begin + "\n" + ruleMark + ssh.FingerprintSHA256(pub) + " wo rk\nHost github.com *.corp\n" +
		"    IdentityFile ~/.config/sshush/pub/" + PubName(pub) + "\n    IdentitiesOnly yes\nHost *\n" + end + "\n"
	if one != want {
		t.Fatalf("got\n%s\nwant\n%s", one, want)
	}
	if again := apply(one, rules("github.com", "*.corp")); again != one {
		t.Errorf("again:\n%s", again)
	}
	// What is around the block stays, wherever it is.
	moved := "IdentityAgent x\n" + strings.TrimPrefix(one, mine) + mine
	other := apply(moved, rules("other"))
	if !strings.HasPrefix(other, "IdentityAgent x\n"+begin) || !strings.HasSuffix(other, end+"\n"+mine) || strings.Contains(other, "github") {
		t.Errorf("moved:\n%s", other)
	}
	// Hosts and rules do not touch each other, nor what the user put there.
	h := Host{Alias: "web", HostName: "10.0.0.1", User: "me", Port: 2222, Jump: "j@jump:22", Public: pub}
	set := func(s string) (string, error) { return SetHost(s, h) }
	both := apply(strings.Replace(one, begin+"\n", begin+"\n# mine, in the block\n", 1), set)
	if apply(both, set) != both {
		t.Error("the host is there twice")
	}
	h.Port = 0
	both = apply(both, set)
	if strings.Contains(both, "Port 2222") || strings.Count(both, "\nHost web\n") != 1 || !strings.Contains(both, "# mine, in the block") {
		t.Errorf("both:\n%s", both)
	}
	if got := Hosts(both); len(got) != 1 || got[0] != "web" {
		t.Errorf("hosts %v", got)
	}
	none := apply(both, func(s string) (string, error) { return SetRules(s, nil) })
	if strings.Contains(none, "github") || !strings.Contains(none, "ProxyJump j@jump:22") {
		t.Errorf("without rules:\n%s", none)
	}
	gone := apply(apply(one, set), func(s string) (string, error) { return RemoveHost(s, "web") })
	if gone != one {
		t.Errorf("removed:\n%s", gone)
	}
	if got := apply(gone, RemoveAll); got != mine {
		t.Errorf("all removed:\n%s", got)
	}
	if got := apply(apply(mine, set), func(s string) (string, error) { return RemoveHost(s, "web") }); got != mine {
		t.Errorf("the empty block stays:\n%s", got)
	}
	if _, err := RemoveHost(one, "web"); err == nil {
		t.Error("removed what is not there")
	}
}

func TestBlock_refuses(t *testing.T) {
	for _, bad := range []string{begin + "\n", end + "\n", begin + "\n" + end + "\n" + begin + "\n" + end + "\n", begin + "\n" + begin + "\n" + end + "\n"} {
		if got, err := SetRules(bad, nil); err == nil {
			t.Errorf("%q became %q", bad, got)
		}
	}
	for _, h := range []Host{
		{}, {Alias: "a"}, {Alias: "a b", HostName: "h"}, {Alias: "*", HostName: "h"}, {Alias: "a", HostName: "h\nProxyCommand x"},
		{Alias: "a", HostName: "-oProxyCommand=x"}, {Alias: "a", HostName: "h", User: "u v"}, {Alias: "a", HostName: "h", Jump: "j\n"},
		{Alias: "a", HostName: "h", Port: 70000}, {Alias: "a", HostName: "x::\ny"}, {Alias: "a", HostName: "h", User: "u$(x)"},
	} {
		if _, err := SetHost("", h); err == nil {
			t.Errorf("took %+v", h)
		}
	}
	if _, err := SetHost("", Host{Alias: "v6", HostName: "::1"}); err != nil {
		t.Error(err)
	}
}

func TestEdit_encodings(t *testing.T) {
	utf16le := func(s string) string {
		b := []byte{0xFF, 0xFE}
		for _, u := range utf16.Encode([]rune(s)) {
			b = append(b, byte(u), byte(u>>8))
		}
		return string(b)
	}
	crlf := func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }
	for name, enc := range map[string]func(string) string{
		"lf":       func(s string) string { return s },
		"crlf":     crlf,
		"bom":      func(s string) string { return "\xEF\xBB\xBF" + crlf(s) },
		"utf16":    func(s string) string { return utf16le(crlf(s)) },
		"no file":  func(s string) string { return strings.TrimPrefix(s, mine) },
		"utf16 lf": utf16le,
	} {
		t.Run(name, func(t *testing.T) {
			dir := home(t)
			path, _ := Path()
			before := enc(mine)
			if before != "" {
				if err := os.MkdirAll(filepath.Join(dir, ".ssh"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			pub := testKey(t)
			change := func(s string) (string, error) { return SetRules(s, []Rule{{pub, "", []string{"h"}}}) }
			e, err := Plan(path, change, pub)
			if err != nil || !e.Changes() || !strings.Contains(e.Diff(), "+ Host h\n") || strings.Contains(e.Diff(), "my own") {
				t.Fatalf("%v %v\n%s", err, e.Changes(), e.Diff())
			}
			if err := e.Apply(); err != nil {
				t.Fatal(err)
			}
			block, _ := change("")
			if got, _ := os.ReadFile(path); string(got) != enc(mine+block) {
				t.Errorf("wrote %q", got)
			}
			if got, _ := os.ReadFile(path + ".bak"); string(got) != before {
				t.Errorf("kept %q", got)
			}
			if _, err := os.Stat(filepath.Join(dir, ".config", "sshush", "pub", PubName(pub))); err != nil {
				t.Error(err)
			}
			e, err = Plan(path, change, pub)
			if err != nil || e.Changes() || e.Diff() != "" {
				t.Errorf("again: %v %q", err, e.Diff())
			}
			e, _ = Plan(path, RemoveAll)
			if err := e.Apply(); err != nil {
				t.Fatal(err)
			}
			if got, _ := os.ReadFile(path); string(got) != before {
				t.Errorf("removed: %q, was %q", got, before)
			}
		})
	}
}

func TestEdit_backups(t *testing.T) {
	home(t)
	path, _ := Path()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{path: mine, path + ".bak": "the user's own copy"} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, alias := range []string{"a1", "a2"} {
		e, err := Plan(path, func(s string) (string, error) { return SetHost(s, Host{Alias: alias, HostName: "h"}) })
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Apply(); err != nil {
			t.Fatal(err)
		}
		if err := e.Apply(); !errors.Is(err, ErrChangedSince) {
			t.Errorf("made over what changed: %v", err)
		}
	}
	if got, _ := os.ReadFile(path + ".bak.old"); string(got) != "the user's own copy" {
		t.Errorf("lost the user's copy: %q", got)
	}
}

// OpenSSH itself reads the block as it is meant.
func TestBlock_opensshReadsIt(t *testing.T) {
	program, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh")
	}
	pub := testKey(t)
	text, err := SetRules("", []Rule{{pub, "work", []string{"*.corp", "github.com"}}})
	if err != nil {
		t.Fatal(err)
	}
	text, err = SetHost(text, Host{Alias: "web", HostName: "x.corp", User: "bob", Port: 2222})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte(text+"Compression yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string][]string{
		"web":        {"hostname x.corp", "user bob", "port 2222", "compression yes"},
		"a.corp":     {PubName(pub), "identitiesonly yes", "compression yes"},
		"github.com": {PubName(pub), "identitiesonly yes", "compression yes"},
		"else":       {"identitiesonly no", "compression yes"},
	} {
		out, err := exec.Command(program, "-G", "-F", path, host).CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		for _, w := range want {
			if !strings.Contains(string(out), w) {
				t.Errorf("%s: no %q in\n%s", host, w, out)
			}
		}
	}
}
