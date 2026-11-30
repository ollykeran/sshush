package tray

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/vault"
	"github.com/ollykeran/sshush/internal/vaultops"
)

// testVault is an initialized, unlocked vault that an agent serves.
type testVault struct {
	dir, path, sock string
	pass            string
	store           *vault.VaultStore
	agent           *vault.VaultAgent
}

// env is the Env a front end for the vault has.
func (v *testVault) env() vaultops.Env {
	return vaultops.Env{VaultPath: v.path, AgentVaultPath: v.path, SocketPath: v.sock, HelloFile: filepath.Join(v.dir, "hello.json")}
}

// lock locks the vault, as 'sshush lock' does.
func (v *testVault) lock(t *testing.T) {
	t.Helper()
	if err := v.agent.Lock(nil); err != nil {
		t.Fatal(err)
	}
}

// newVault serves a vault until the test ends.
func newVault(t *testing.T) *testVault {
	t.Helper()
	// Not t.TempDir(): its path can be too long for a Unix socket.
	base := "/tmp"
	if runtime.GOOS == "windows" {
		base = "" // %TEMP%
	}
	dir, err := os.MkdirTemp(base, "sshush-tray-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	v := &testVault{dir: dir, path: filepath.Join(dir, "vault.json"), sock: filepath.Join(dir, "agent.sock"), pass: "tray-test"}
	if v.store, err = vault.Open(v.path); err != nil {
		t.Fatal(err)
	}
	if err := vault.Init(v.store, []byte(v.pass)); err != nil {
		t.Fatal(err)
	}
	v.agent = vault.NewVaultAgent(v.store)
	if err := v.agent.Unlock([]byte(v.pass)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready, stopped := make(chan struct{}), make(chan error, 1)
	go func() {
		stopped <- agent.ListenAndServe(ctx, v.sock, v.agent, agent.WithReady(func() { close(ready) }))
	}()
	t.Cleanup(cancel)
	select {
	case <-ready:
	case err := <-stopped:
		t.Fatalf("vault agent: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("vault agent did not become ready")
	}
	return v
}
