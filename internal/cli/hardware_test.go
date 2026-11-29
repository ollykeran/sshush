package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/hw/hwemu"
	"github.com/ollykeran/sshush/internal/keys"
	"github.com/ollykeran/sshush/internal/utils"
)

func TestCreateHardware(t *testing.T) {
	d := &hwemu.Device{}
	defer hw.Use(d.Providers())()
	dir := t.TempDir()
	for _, s := range []keys.Spec{
		{Type: "ed25519-sk", Verify: true, Application: "ssh:work"},
		{Type: "ECDSA-SK", Resident: true},
		{Type: "ecdsa-tpm", Protect: hw.ProtectPIN},
		{Type: "rsa-tpm", Protect: hw.ProtectHello},
	} {
		s.Comment = "c"
		path := filepath.Join(dir, "id_"+s.Type)
		if err := runCreateSpec(s, path, false); err != nil {
			t.Fatalf("%+v: %v", s, err)
		}
		parsed, raw, signer, err := keys.LoadKeyMaterial(path)
		if err != nil || parsed.Comment != "c" {
			t.Fatalf("%+v %v", parsed, err)
		}
		k := raw.(*hw.Key)
		if i := k.Info(); i.PIN != (s.Verify || s.Protect == hw.ProtectPIN) || i.Hello != (s.Protect == hw.ProtectHello) {
			t.Errorf("%s: %+v", s.Type, i)
		}
		if _, err := signer.Sign(nil, []byte("data")); err != nil {
			t.Errorf("%s: %v", s.Type, err)
		}
		if err := keys.SaveWithComment(raw, "renamed", path); err != nil {
			t.Errorf("%s: rename: %v", s.Type, err)
		}
		if info, err := keys.ReadPublic(path); err != nil || info.Comment != "renamed" {
			t.Errorf("%s: %+v %v", s.Type, info, err)
		}
	}
	if found := utils.DiscoverKeyPaths([]string{dir}, false, false, false); len(found) != 4 {
		t.Errorf("found %v", found)
	}
	for _, s := range []keys.Spec{
		{Type: "ed25519", Resident: true},
		{Type: "ecdsa-tpm", Verify: true},
		{Type: "ed25519-sk", Protect: hw.ProtectPIN},
		{Type: "ed25519-sk", Application: "https://example.com"},
	} {
		if err := runCreateSpec(s, filepath.Join(dir, "bad"), false); err == nil {
			t.Errorf("%+v taken", s)
		}
	}
	if _, err := effectiveBitsForCreate(newCreateCommand(), []string{"rsa-tpm", "4096"}, 0); err == nil {
		t.Error("a size was taken for a key in the TPM")
	}
}

// A key in the TPM that nothing refers to could never be found again.
func TestCreateHardwareLeavesNothingBehind(t *testing.T) {
	dev := t.TempDir()
	defer hw.Use((&hwemu.Device{Dir: dev}).Providers())()
	path := filepath.Join(t.TempDir(), "dir")
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := runCreateSpec(keys.Spec{Type: "ecdsa-tpm"}, path, true); err == nil {
		t.Fatal("a directory was written over")
	}
	if left, _ := os.ReadDir(dev); len(left) != 0 {
		t.Errorf("left in the TPM: %v", left)
	}
}

func TestImportResident(t *testing.T) {
	defer hw.Use((&hwemu.Device{}).Providers())()
	old := sshKeygenResident
	defer func() { sshKeygenResident = old }()
	sshKeygenResident = func(dir string) error {
		_, err := keys.CreatePair(keys.Spec{Type: "ed25519-sk", Resident: true, Comment: "ssh:"}, dir, "id_ed25519_sk_rk")
		return err
	}
	out := t.TempDir()
	cmd := newImportCommand()
	cmd.SetArgs([]string{"fido-resident", "--to", "files", "--dir", out, "--no-passphrase"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if found := utils.DiscoverKeyPaths([]string{out}, false, false, false); len(found) != 1 {
		t.Errorf("found %v", found)
	}
	sshKeygenResident = func(string) error { return nil }
	cmd.SetArgs([]string{"fido-resident", "--to", "files", "--dir", out, "--no-passphrase"})
	if err := cmd.Execute(); err == nil {
		t.Error("no keys, and no error")
	}
}
