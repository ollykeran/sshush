package e2e

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/quickunlock"
	"golang.org/x/sys/windows"
)

// The vault unlocks by itself when the agent starts, once that is asked for,
// and no longer once its passphrase is changed. DPAPI is the real one: it asks
// nobody. The daemon is the real one too, so it is hardened.
func TestE2E_HelloAtSignIn(t *testing.T) {
	dir := e2eWorkDir(t)
	binDir := buildBins(t)
	address := e2eAgentAddress(t, dir)
	configPath := writeE2EConfig(t, dir, address, filepath.Join(dir, "vault.json"), nil)
	run := func(stdin string, args ...string) (string, int) {
		t.Helper()
		// From a file, as a child may read its answers in one go.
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
	locked := func() bool {
		t.Helper()
		s, err := agent.Open(address)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		b, err := s.Backend()
		if err != nil {
			t.Fatal(err)
		}
		return b.VaultLocked
	}
	t.Cleanup(func() { runSSHush(t, binDir, configPath, dir, nil, "stop") })
	must(e2ePassphrase+e2ePassphrase, "vault", "init", "--no-recovery")
	must(e2ePassphrase, "start")

	if out, code := run("not the passphrase\n", "vault", "hello", "enable", "--at-sign-in"); code == 0 {
		t.Errorf("enabled with the wrong passphrase:\n%s", out)
	}
	if out := must("", "vault", "hello", "status"); !strings.Contains(out, "Off") {
		t.Errorf("status: %s", out)
	}
	must(e2ePassphrase, "vault", "hello", "enable", "--at-sign-in")
	if out := must("", "vault", "hello", "status"); !strings.Contains(out, "On") {
		t.Errorf("status: %s", out)
	}
	if _, err := os.Stat(quickunlock.File(dir)); err != nil {
		t.Errorf("not kept beside the config: %v", err)
	}

	must("", "stop")
	must("", "start")
	if locked() {
		t.Error("the agent started locked")
	}
	must("", "lock")
	if !locked() {
		t.Error("unlocked itself after it was locked")
	}
	must("", "unlock", "--hello")
	if locked() {
		t.Error("unlock --hello left it locked")
	}

	notReadable(t, dir)

	const other = "another e2e passphrase A1!\n"
	if out := must(e2ePassphrase+other+other, "vault", "passwd", "--no-recovery"); !strings.Contains(out, "is off now") {
		t.Errorf("passwd does not say that quick unlock is off: %s", out)
	}
	must("", "stop")
	must("", "start")
	if !locked() {
		t.Error("unlocked with what was kept of the old passphrase")
	}
	if out, code := run("", "unlock", "--hello"); code == 0 {
		t.Errorf("unlock --hello worked:\n%s", out)
	}
}

// notReadable checks that this process may not read the daemon's memory.
func notReadable(t *testing.T, dir string) {
	t.Helper()
	pids, _ := filepath.Glob(filepath.Join(dir, "*.pid"))
	if len(pids) != 1 {
		t.Fatalf("pidfiles: %v", pids)
	}
	data, err := os.ReadFile(pids[0])
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.OpenProcess(windows.PROCESS_VM_READ, false, uint32(pid))
	if err == nil {
		_ = windows.CloseHandle(h)
		if windows.GetCurrentProcessToken().IsElevated() {
			t.Log("readable by an administrator's process with debug privilege")
			return
		}
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Errorf("reading the daemon's memory: %v, want it denied", err)
	}
}
