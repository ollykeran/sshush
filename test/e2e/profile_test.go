package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/agent"
)

// Switching profiles locks the one vault and serves the other, and a profile
// with an endpoint of its own has an agent beside the main one.
func TestE2E_Profiles(t *testing.T) {
	dir := e2eWorkDir(t)
	binDir := buildBins(t)
	address, own := e2eAgentAddress(t, dir), e2eAgentAddress(t, dir)
	if own == address {
		own += "2"
	}
	home, work := filepath.Join(dir, "home.json"), filepath.Join(dir, "work.json")
	configPath := writeE2EConfig(t, dir, address, home, nil)
	run := func(stdin string, args ...string) (string, int) {
		t.Helper()
		in := filepath.Join(dir, "stdin.txt")
		if err := os.WriteFile(in, []byte(stdin), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(in)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		stdout, stderr, code := runSSHush(t, binDir, configPath, dir, f, args...)
		return stdout + stderr, code
	}
	must := func(stdin string, args ...string) string {
		t.Helper()
		out, code := run(stdin, args...)
		if code != 0 {
			t.Fatalf("%v: exit %d\n%s", args, code, out)
		}
		return out
	}
	keys := func(address string) string {
		t.Helper()
		s, err := agent.Open(address)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		list, err := s.List()
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, k := range list {
			out = append(out, k.Comment)
		}
		return strings.Join(out, " ")
	}
	t.Cleanup(func() { runSSHush(t, binDir, configPath, dir, nil, "stop") })

	must(e2ePassphrase+e2ePassphrase, "vault", "init", "--no-recovery")
	must(e2ePassphrase, "start")
	must("", "vault", "add", writeE2ETestKey(t, dir, "id_home", "home-key"))
	if out, code := run("", "profile", "use", "work"); code == 0 {
		t.Errorf("used a profile that is not there:\n%s", out)
	}
	must("", "profile", "add", "work", "--vault-path", work, "--socket-path", own)
	if out, code := run("", "profile", "use", "work"); code == 0 {
		t.Errorf("used a profile with no vault:\n%s", out)
	}
	if got := keys(address); got != "home-key" {
		t.Errorf("what was refused changed what is served: %q", got)
	}
	must(e2ePassphrase+e2ePassphrase, "vault", "init", "--no-recovery", "--vault-path", work)

	must(e2ePassphrase, "profile", "use", "work")
	if got := keys(address); got != "" {
		t.Errorf("work lists %q", got)
	}
	must("", "vault", "add", writeE2ETestKey(t, dir, "id_work", "work-key"))
	if got := keys(address); got != "work-key" {
		t.Errorf("work lists %q", got)
	}
	if out := must("", "profile", "list"); !strings.Contains(out, "* work") {
		t.Errorf("listed\n%s", out)
	}

	must(e2ePassphrase, "profile", "use", "default")
	if got := keys(address); got != "home-key" {
		t.Errorf("home lists %q", got)
	}
	// A reload after the config was edited by hand serves the other vault too,
	// and takes no key out of either.
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte(strings.Replace(string(data), "[agent]", "[agent]\nprofile = 'work'", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	must(e2ePassphrase, "reload")
	if got := keys(address); got != "work-key" {
		t.Errorf("after the reload it lists %q", got)
	}
	must(e2ePassphrase, "profile", "use", "default")
	if got := keys(address); got != "home-key" {
		t.Errorf("home lists %q", got)
	}

	// One beside the other.
	t.Run("own agent", func(t *testing.T) {
		t.Setenv("SSHUSH_PROFILE", "work")
		must(e2ePassphrase, "start")
		t.Cleanup(func() { runSSHush(t, binDir, configPath, dir, nil, "stop") })
		if a, b := keys(address), keys(own); a != "home-key" || b != "work-key" {
			t.Errorf("the main one lists %q and work's %q", a, b)
		}
		must("", "stop")
		if got := keys(address); got != "home-key" {
			t.Errorf("stopping the one stopped the other: %q", got)
		}
	})
}

// A key is replaced, and the replaced one removed.
func TestE2E_RotateAndAudit(t *testing.T) {
	dir := e2eWorkDir(t)
	binDir := buildBins(t)
	// The audit looks in ~/.ssh: not in the developer's.
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	address := e2eAgentAddress(t, dir)
	configPath := writeE2EConfig(t, dir, address, filepath.Join(dir, "vault.json"), nil)
	must := func(stdin string, args ...string) string {
		t.Helper()
		stdout, stderr, code := runSSHush(t, binDir, configPath, dir, strings.NewReader(stdin), args...)
		if code != 0 {
			t.Fatalf("%v: exit %d\n%s%s", args, code, stdout, stderr)
		}
		return stdout + stderr
	}
	t.Cleanup(func() { runSSHush(t, binDir, configPath, dir, nil, "stop") })
	must(e2ePassphrase+e2ePassphrase, "vault", "init", "--no-recovery")
	must(e2ePassphrase, "start")
	must("", "vault", "add", writeE2ETestKey(t, dir, "id_old", "old"))
	must("", "vault", "tag", "old", "corp")
	must("", "vault", "expires", "old", "2020-01-01")
	must("", "vault", "note", "old", "ask Ann")
	if out := must("", "audit"); !strings.Contains(out, "2020-01-01") || !strings.Contains(out, "no passphrase") {
		t.Errorf("audit:\n%s", out)
	}
	if out := must("", "list", "-v"); !strings.Contains(out, "Tags: corp") || !strings.Contains(out, "Notes: ask Ann") || !strings.Contains(out, "Age:") {
		t.Errorf("list -v:\n%s", out)
	}
	must("", "rotate", "old", "--no-deploy", "--retire-in", "0", "--comment", "new")
	if out := must("", "vault", "tag", "new"); !strings.Contains(out, "corp") {
		t.Errorf("the new key's tags: %s", out)
	}
	if out := must("", "audit"); !strings.Contains(out, "rotate --finish") {
		t.Errorf("audit does not say to remove the old key:\n%s", out)
	}
	if _, _, code := runSSHush(t, binDir, configPath, dir, strings.NewReader("n\n"), "rotate", "--finish", "old", "--no-deploy"); code == 0 {
		t.Error("the old key was removed without a yes")
	}
	must("y\n", "rotate", "--finish", "old", "--no-deploy")
	if out := must("", "vault", "list"); strings.Contains(out, " old ") || !strings.Contains(out, "new") {
		t.Errorf("the vault has\n%s", out)
	}
}
