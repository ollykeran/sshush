package hw_test

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha512"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/hw/hwemu"
	"github.com/ollykeran/sshush/internal/openssh"
	ssh "golang.org/x/crypto/ssh"
)

func emulate(t *testing.T) *hwemu.Device {
	t.Helper()
	d := &hwemu.Device{}
	t.Cleanup(hw.Use(d.Providers()))
	return d
}

func sign(t *testing.T, k *hw.Key, algorithm string) (*ssh.Signature, error) {
	t.Helper()
	s, err := hw.NewSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	return s.(ssh.AlgorithmSigner).SignWithAlgorithm(nil, []byte("data"), algorithm)
}

func TestFIDOSignsAsOpenSSHChecks(t *testing.T) {
	d := emulate(t)
	for _, typ := range []string{ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256} {
		for _, verify := range []bool{false, true} {
			k, err := hw.CreateFIDO(hw.FIDOOptions{Type: typ, Verify: verify, Resident: verify})
			if err != nil {
				t.Fatal(err)
			}
			if i := k.Info(); !i.Touch || i.PIN != verify {
				t.Errorf("%s: info %+v", typ, i)
			}
			sig, err := sign(t, k, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := k.Public.Verify([]byte("data"), sig); err != nil || sig.Format != typ || len(sig.Rest) != 5 {
				t.Errorf("%s: %v %+v", typ, err, sig)
			}
			if _, err := sign(t, k, ssh.KeyAlgoED25519); err == nil {
				t.Error("signed with another algorithm")
			}
		}
	}
	k, _ := hw.CreateFIDO(hw.FIDOOptions{Type: ssh.KeyAlgoSKED25519, Verify: true})
	d.Unverified = true
	if _, err := sign(t, k, ""); err == nil {
		t.Error("a signature without the PIN was taken")
	}
	d.Unverified, d.Untouched = false, true
	if _, err := sign(t, k, ""); err == nil {
		t.Error("a signature without a touch was taken")
	}
	d.Untouched, d.Err = false, hw.ErrCancelled
	if _, err := sign(t, k, ""); !errors.Is(err, hw.ErrCancelled) {
		t.Errorf("cancelled: %v", err)
	}
	for _, app := range []string{"https://example.com", "ssh:a b", "ssh:" + strings.Repeat("x", 200)} {
		if _, err := hw.CreateFIDO(hw.FIDOOptions{Type: ssh.KeyAlgoSKED25519, Application: app}); err == nil {
			t.Errorf("application %q taken", app)
		}
	}
}

func TestSignTimesOut(t *testing.T) {
	d := emulate(t)
	k, _ := hw.CreateFIDO(hw.FIDOOptions{Type: ssh.KeyAlgoSKED25519})
	old := hw.SignTimeout
	hw.SignTimeout = -990 * time.Millisecond
	defer func() { hw.SignTimeout = old }()
	d.Delay = time.Second
	if _, err := sign(t, k, ""); !errors.Is(err, hw.ErrTimeout) {
		t.Errorf("got %v", err)
	}
}

func TestTPMKeys(t *testing.T) {
	d := emulate(t)
	for _, alg := range []string{hw.TPMECDSA, hw.TPMRSA} {
		k, err := hw.CreateTPM(alg, hw.ProtectHello)
		if err != nil {
			t.Fatal(err)
		}
		was := d.Verified
		sig, err := sign(t, k, "")
		if err != nil {
			t.Fatal(err)
		}
		if sig.Format == ssh.KeyAlgoRSA {
			t.Error("signed with SHA-1")
		}
		if d.Verified != was+1 {
			t.Error("Windows Hello was not asked")
		}
		d.VerifyErr = errors.New("no")
		if _, err := sign(t, k, ""); err == nil {
			t.Error("signed though Windows Hello refused")
		}
		d.VerifyErr = nil

		block, err := hw.MarshalPrivateKey(k, "tpm key")
		if err != nil {
			t.Fatal(err)
		}
		got, comment, ok, err := hw.Parse(pem.EncodeToMemory(block), nil)
		if err != nil || !ok || comment != "tpm key" || got.Name != k.Name || got.Protect != k.Protect {
			t.Errorf("round trip: %+v %q %v %v", got, comment, ok, err)
		}
		if _, err := hw.MarshalPrivateKeyWithPassphrase(k, "", []byte("pw")); !errors.Is(err, hw.ErrNotExportable) {
			t.Errorf("with a passphrase: %v", err)
		}
		if alg == hw.TPMRSA {
			if sig, err := sign(t, k, ssh.KeyAlgoRSASHA512); err != nil || sig.Format != ssh.KeyAlgoRSASHA512 {
				t.Errorf("SHA-512: %v", err)
			}
			if _, err := sign(t, k, ssh.KeyAlgoRSA); err == nil {
				t.Error("signed ssh-rsa")
			}
		}
		if err := k.Delete(); err != nil {
			t.Fatal(err)
		}
		if _, err := sign(t, k, ""); !errors.Is(err, hw.ErrGone) {
			t.Errorf("deleted: %v", err)
		}
	}
}

// A reference may come from anyone who can add a key, and must not reach keys
// that sshush did not make for SSH.
func TestReferencesToOtherKeysAreRefused(t *testing.T) {
	emulate(t)
	k, err := hw.CreateTPM(hw.TPMECDSA, "")
	if err != nil {
		t.Fatal(err)
	}
	other, err := hw.CreateTPM(hw.TPMECDSA, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sshush-vault-00112233445566778899aabbccddeeff", "other", k.Name + "x", "x" + k.Name, ""} {
		bad := *k
		bad.Name = name
		if _, err := hw.NewSigner(&bad); err == nil {
			t.Errorf("%q taken", name)
		}
		block, _ := hw.MarshalPrivateKey(&bad, "")
		if _, _, _, err := hw.Parse(pem.EncodeToMemory(block), nil); err == nil {
			t.Errorf("%q parsed", name)
		}
	}
	swapped := *k
	swapped.Name = other.Name
	if _, err := sign(t, &swapped, ""); err == nil {
		t.Error("another key's signature was taken")
	}
	card := &hw.Key{Kind: hw.KindCard, Public: k.Public, Thumbprint: "AA"}
	if _, err := hw.MarshalPrivateKey(card, ""); !errors.Is(err, hw.ErrNotExportable) {
		t.Errorf("a card: %v", err)
	}
	for _, body := range []string{"", "{", `{"kind":"card","name":"x"}`, `{"kind":"tpm"}`} {
		if _, _, ok, err := hw.Parse(pem.EncodeToMemory(&pem.Block{Type: openssh.HardwareRefType, Bytes: []byte(body)}), nil); !ok || err == nil {
			t.Errorf("%q parsed", body)
		}
	}
}

func TestCards(t *testing.T) {
	d := emulate(t)
	for _, c := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		if _, err := d.Insert("CN "+c.Params().Name, c); err != nil {
			t.Fatal(err)
		}
	}
	list, err := hw.ListCards()
	if err != nil || len(list) != 3 {
		t.Fatalf("%v %v", list, err)
	}
	for _, k := range list {
		if _, err := sign(t, k.Key, ""); err != nil {
			t.Errorf("%s: %v", k.Comment, err)
		}
	}
	if got := hw.Thumbprint("\u200e0a 1b:2c"); got != "0A1B2C" {
		t.Errorf("thumbprint %q", got)
	}
}

func sshKeygen(t *testing.T, args ...string) string {
	t.Helper()
	exe, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen")
	}
	out, err := exec.Command(exe, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// What is written is read by OpenSSH, and what OpenSSH writes is read here.
func TestSecurityKeyFilesAreOpenSSHs(t *testing.T) {
	emulate(t)
	for _, typ := range []string{ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256} {
		k, err := hw.CreateFIDO(hw.FIDOOptions{Type: typ, Application: "ssh:test", Verify: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, pass := range []string{"", "secret phrase"} {
			path := filepath.Join(t.TempDir(), "id")
			block, err := hw.MarshalPrivateKeyWithPassphrase(k, "a comment", []byte(pass))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
				t.Fatal(err)
			}
			want := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.Public)))
			if got := sshKeygen(t, "-y", "-P", pass, "-f", path); !strings.HasPrefix(got, want) {
				t.Errorf("ssh-keygen reads %q, not %q", got, want)
			}
			sshKeygen(t, "-p", "-P", pass, "-N", "another one", "-f", path)
			data, _ := os.ReadFile(path)
			if _, _, ok, err := hw.Parse(data, nil); !ok || !errors.Is(err, openssh.ErrEncryptedPrivateKey) {
				t.Errorf("encrypted: %v %v", ok, err)
			}
			if _, _, _, err := hw.Parse(data, []byte("wrong")); err == nil || strings.Contains(err.Error(), "not a security key") {
				t.Errorf("wrong passphrase: %v", err)
			}
			got, comment, _, err := hw.Parse(data, []byte("another one"))
			if err != nil {
				t.Fatal(err)
			}
			if comment != "a comment" || !bytes.Equal(got.SK.Handle, k.SK.Handle) || got.SK.Flags != k.SK.Flags || got.SK.Application != "ssh:test" {
				t.Errorf("got %+v %q", got.SK, comment)
			}
			if _, err := sign(t, got, ""); err != nil {
				t.Error(err)
			}
		}
	}
}

// ssh-keygen, which is not of our making, checks the signatures.
func TestSignaturesVerifyWithOpenSSH(t *testing.T) {
	emulate(t)
	dir := t.TempDir()
	var keys []*hw.Key
	for _, typ := range []string{ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256} {
		k, err := hw.CreateFIDO(hw.FIDOOptions{Type: typ})
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	for _, alg := range []string{hw.TPMECDSA, hw.TPMRSA} {
		k, err := hw.CreateTPM(alg, "")
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	exe, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen")
	}
	for _, k := range keys {
		sum := sha512.Sum512([]byte("message"))
		s, _ := hw.NewSigner(k)
		alg := ""
		if k.Public.Type() == ssh.KeyAlgoRSA {
			alg = ssh.KeyAlgoRSASHA512
		}
		signed := append([]byte("SSHSIG"), ssh.Marshal(struct {
			NS, Reserved, Alg string
			Hash              []byte
		}{"file", "", "sha512", sum[:]})...)
		sig, err := s.(ssh.AlgorithmSigner).SignWithAlgorithm(nil, signed, alg)
		if err != nil {
			t.Fatal(err)
		}
		blob := append([]byte("SSHSIG\x00\x00\x00\x01"), ssh.Marshal(struct {
			Pub               []byte
			NS, Reserved, Alg string
			Sig               []byte
		}{k.Public.Marshal(), "file", "", "sha512", ssh.Marshal(sig)})...)
		sigFile, allowed := filepath.Join(dir, "sig"), filepath.Join(dir, "allowed")
		_ = os.WriteFile(sigFile, pem.EncodeToMemory(&pem.Block{Type: "SSH SIGNATURE", Bytes: blob}), 0o600)
		_ = os.WriteFile(allowed, append([]byte("me "), ssh.MarshalAuthorizedKey(k.Public)...), 0o600)
		cmd := exec.Command(exe, "-Y", "verify", "-f", allowed, "-I", "me", "-n", "file", "-s", sigFile)
		cmd.Stdin = strings.NewReader("message")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v %s", k.Public.Type(), err, out)
		}
	}
}
