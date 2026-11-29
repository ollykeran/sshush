package vaultops

import (
	"errors"
	"os"
	"testing"

	"github.com/ollykeran/sshush/internal/quickunlock"
	"github.com/ollykeran/sshush/internal/quickunlock/quickunlocktest"
	"github.com/ollykeran/sshush/internal/vault"
)

func helloFixture(t *testing.T, recovery bool) (*fixture, Env, *quickunlocktest.Device) {
	t.Helper()
	f := startVaultAgent(t, recovery)
	d := quickunlocktest.New()
	env := f.silentEnv()
	env.Device, env.HelloFile = d, quickunlock.File(t.TempDir())
	return f, env, d
}

func TestHello_unlocks(t *testing.T) {
	for _, m := range []quickunlock.Method{quickunlock.Hello, quickunlock.TPM, quickunlock.SignIn} {
		f, env, _ := helloFixture(t, false)
		if s := Hello(env); s.Method != "" {
			t.Fatalf("before: %+v", s)
		}
		f.lock(t) // enrolling goes by the passphrase, not by being unlocked
		if err := EnableHello(env, vault.Credential{Passphrase: f.pass}, m); err != nil {
			t.Fatalf("%s: enable: %v", m, err)
		}
		if !backendOf(t, f).VaultLocked {
			t.Errorf("%s: enabling unlocked the vault", m)
		}
		if s := Hello(env); !s.On(m) || s.Asks() != m.Asks() {
			t.Errorf("%s: status %+v", m, s)
		}
		if err := UnlockHello(env); err != nil {
			t.Fatalf("%s: unlock: %v", m, err)
		}
		if backendOf(t, f).VaultLocked {
			t.Errorf("%s: still locked", m)
		}
		if err := UnlockHello(env); CodeOf(err) != CodeNotLocked {
			t.Errorf("%s: unlock again: %v", m, err)
		}
		if on, err := DisableHello(env); !on || err != nil {
			t.Errorf("%s: disable: %v, %v", m, on, err)
		}
		f.lock(t)
		if err := UnlockHello(env); CodeOf(err) != CodeHelloOff {
			t.Errorf("%s: unlock once off: %v", m, err)
		}
	}
}

// Nobody is asked by the device before the passphrase is known to be right,
// and an unlocked agent does not do in its place.
func TestHello_enableNeedsThePassphrase(t *testing.T) {
	f, env, d := helloFixture(t, false)
	err := EnableHello(env, vault.Credential{Passphrase: []byte("wrong")}, quickunlock.Hello)
	if CodeOf(err) != CodeWrongPassphrase || d.Asked != 0 || len(d.Keys) != 0 {
		t.Errorf("%v, asked %d times, keys %v", err, d.Asked, d.Keys)
	}
	if err := EnableHello(env, vault.Credential{}, quickunlock.Hello); CodeOf(err) != CodeWrongPassphrase {
		t.Errorf("no credential: %v", err)
	}
	if _, err := os.Stat(env.HelloFile); !errors.Is(err, os.ErrNotExist) {
		t.Error("a file was written")
	}
	d.Missing[quickunlock.Hello] = true
	if err := EnableHello(env, vault.Credential{Passphrase: f.pass}, quickunlock.Hello); CodeOf(err) != CodeHelloUnavailable {
		t.Errorf("unavailable: %v", err)
	}
}

func TestHello_cancelled(t *testing.T) {
	f, env, d := helloFixture(t, false)
	if err := EnableHello(env, vault.Credential{Passphrase: f.pass}, quickunlock.Hello); err != nil {
		t.Fatal(err)
	}
	f.lock(t)
	d.Fail = errors.New("cancelled")
	if err := UnlockHello(env); CodeOf(err) != CodeHelloFailed {
		t.Errorf("%v", err)
	}
	d.Fail = nil
	if err := UnlockHello(env); err != nil {
		t.Errorf("afterwards: %v", err)
	}
}

// Changing the method leaves no key of the one before behind.
func TestHello_changeOfMethod(t *testing.T) {
	f, env, d := helloFixture(t, false)
	cred := vault.Credential{Passphrase: f.pass}
	for _, m := range []quickunlock.Method{quickunlock.Hello, quickunlock.Hello, quickunlock.SignIn} {
		if err := EnableHello(env, cred, m); err != nil {
			t.Fatal(err)
		}
		f.lock(t)
		if err := UnlockHello(env); err != nil {
			t.Errorf("%s: %v", m, err)
		}
	}
	if len(d.Keys) != 0 {
		t.Errorf("left %v", d.Keys)
	}
}

// A new passphrase is a new master key: what was wrapped goes, and a copy of
// it does not unlock. A new recovery phrase changes nothing.
func TestHello_passphraseChange(t *testing.T) {
	f, env, d := helloFixture(t, true)
	cred := vault.Credential{Passphrase: f.pass}
	if err := EnableHello(env, cred, quickunlock.Hello); err != nil {
		t.Fatal(err)
	}
	if _, err := RegenerateRecovery(env, cred); err != nil {
		t.Fatal(err)
	}
	if s := Hello(env); !s.On(quickunlock.Hello) {
		t.Errorf("after a new recovery phrase: %+v", s)
	}
	copied, err := os.ReadFile(env.HelloFile)
	if err != nil {
		t.Fatal(err)
	}
	res, err := ChangePassphrase(env, cred, []byte("another passphrase"), true)
	if err != nil || res.HelloOff != quickunlock.Hello {
		t.Fatalf("change: %+v, %v", res, err)
	}
	if s := Hello(env); s.Method != "" || len(d.Keys) != 0 {
		t.Errorf("after: %+v, keys %v", s, d.Keys)
	}
	f.lock(t)
	if err := os.WriteFile(env.HelloFile, copied, 0o600); err != nil {
		t.Fatal(err)
	}
	asked := d.Asked
	if s := Hello(env); !s.Stale || s.On(quickunlock.Hello) {
		t.Errorf("an old copy: %+v", s)
	}
	if err := UnlockHello(env); CodeOf(err) != CodeHelloStale || d.Asked != asked {
		t.Errorf("an old copy: %v, asked %d times", err, d.Asked-asked)
	}
	if !backendOf(t, f).VaultLocked {
		t.Error("an old copy unlocked the vault")
	}
}

// The agent itself refuses a master key that is not the vault's.
func TestHello_agentRefusesAnotherKey(t *testing.T) {
	f, env, d := helloFixture(t, false)
	if err := EnableHello(env, vault.Credential{Passphrase: f.pass}, quickunlock.SignIn); err != nil {
		t.Fatal(err)
	}
	f.lock(t)
	e, err := quickunlock.Load(env.HelloFile)
	if err != nil {
		t.Fatal(err)
	}
	e.Wrapped[len(e.Wrapped)-1] ^= 1
	if err := e.Save(env.HelloFile); err != nil {
		t.Fatal(err)
	}
	if err := UnlockHello(env); CodeOf(err) != CodeHelloStale {
		t.Errorf("%v", err)
	}
	_ = d
}
