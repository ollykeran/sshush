package vault

import (
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/hw/hwemu"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func TestVaultKeepsHardwareKeys(t *testing.T) {
	d := &hwemu.Device{}
	defer hw.Use(d.Providers())()
	ext, cleanup := setupExtendedAgent(t, "vault")
	defer cleanup()
	a := ext.(*VaultAgent)

	sk, err := hw.CreateFIDO(hw.FIDOOptions{Type: ssh.KeyAlgoSKED25519})
	if err != nil {
		t.Fatal(err)
	}
	tpm, err := hw.CreateTPM(hw.TPMRSA, hw.ProtectHello)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []*hw.Key{sk, tpm} {
		block, err := hw.MarshalPrivateKey(k, "hard")
		if err != nil {
			t.Fatal(err)
		}
		added, autoload, _, err := parseAddKeyOptsPayload(buildAddKeyOptsPayloadPEM(pem.EncodeToMemory(block), "", true))
		if err != nil || !autoload || added.Comment != "hard" {
			t.Fatalf("%+v %v", added, err)
		}
		if err := a.addKeyWithAutoload(added, true, ""); err != nil {
			t.Fatal(err)
		}
		sig, err := a.SignWithFlags(k.Public, []byte("data"), 0)
		if err != nil || k.Public.Verify([]byte("data"), sig) != nil {
			t.Fatalf("sign: %v", err)
		}
		if info, ok := a.Hardware(fingerprint(k.Public)); !ok || info != k.Info() {
			t.Errorf("info: %+v %v", info, ok)
		}
	}
	// Read back from the file.
	store, err := Open(a.store.Path())
	if err != nil {
		t.Fatal(err)
	}
	for fp, m := range store.AllMeta() {
		if m.Hardware == nil {
			t.Errorf("%s is not said to be in hardware", fp)
		}
	}
	weak := *tpm
	weak.Protect = ""
	if err := a.Add(sshagent.AddedKey{PrivateKey: &weak}); err != nil {
		t.Fatal(err)
	}
	d.VerifyErr = errors.New("no")
	if _, err := a.Sign(tpm.Public, []byte("data")); err == nil {
		t.Error("adding the key again took away that Windows Hello is asked")
	}

	d.Delay = 200 * time.Millisecond
	done := make(chan error, 1)
	go func() { _, err := a.Sign(sk.Public, []byte("data")); done <- err }()
	time.Sleep(50 * time.Millisecond)
	if err := a.Lock(nil); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, errLocked) {
		t.Errorf("locked while the key waited: %v", err)
	}
	if _, ok := a.Hardware(fingerprint(sk.Public)); ok {
		t.Error("a locked vault says what it holds")
	}
}
