package keys

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/openssh"
	"github.com/ollykeran/sshush/internal/ppk"
	ssh "golang.org/x/crypto/ssh"
)

// fixturePassphrase protects every encrypted file in testdata. The files were
// made with ssh-keygen (OpenSSH, -m PEM, -m PKCS8) and puttygen (.ppk).
const fixturePassphrase = "sshush-test"

var encryptedFixtures = []struct {
	file    string
	format  string
	comment string
	keyType string
}{
	{"openssh_ed25519", FormatOpenSSH, "fixture-ed25519", ssh.KeyAlgoED25519},
	{"openssh_rsa", FormatOpenSSH, "fixture-rsa", ssh.KeyAlgoRSA},
	{"openssh_ecdsa", FormatOpenSSH, "fixture-ecdsa", ssh.KeyAlgoECDSA256},
	{"pem_rsa", FormatPEM, "fixture-pem-rsa", ssh.KeyAlgoRSA},
	{"pkcs8_rsa", FormatPKCS8, "fixture-pkcs8-rsa", ssh.KeyAlgoRSA},
	{"pkcs8_ecdsa", FormatPKCS8, "fixture-pkcs8-ecdsa", ssh.KeyAlgoECDSA384},
}

// answer returns a PassphraseFunc giving each of passes in turn, and counts calls.
func answer(calls *int, passes ...string) PassphraseFunc {
	return func(string) ([]byte, error) {
		i := *calls
		*calls++
		if i >= len(passes) {
			return nil, errors.New("asked too often")
		}
		return []byte(passes[i]), nil
	}
}

func publicFromPub(t *testing.T, path string) ssh.PublicKey {
	t.Helper()
	data, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestLoadWithPassphrase_fixtures(t *testing.T) {
	for _, fx := range encryptedFixtures {
		t.Run(fx.file, func(t *testing.T) {
			path := filepath.Join("testdata", fx.file)
			calls := 0
			parsed, raw, signer, err := LoadWithPassphrase(path, answer(&calls, fixturePassphrase))
			if err != nil {
				t.Fatalf("LoadWithPassphrase: %v", err)
			}
			if calls != 1 {
				t.Fatalf("asked %d times, want 1", calls)
			}
			if parsed.Comment != fx.comment || parsed.KeyType != fx.keyType {
				t.Fatalf("comment %q type %q, want %q %q", parsed.Comment, parsed.KeyType, fx.comment, fx.keyType)
			}
			if raw == nil {
				t.Fatal("raw key nil")
			}
			want := publicFromPub(t, path)
			sig, err := signer.Sign(rand.Reader, []byte("data"))
			if err != nil {
				t.Fatal(err)
			}
			if err := want.Verify([]byte("data"), sig); err != nil {
				t.Fatalf("signature does not verify with the .pub key: %v", err)
			}

			info, err := ReadPublic(path)
			if err != nil {
				t.Fatalf("ReadPublic: %v", err)
			}
			if !info.Encrypted || info.Format != fx.format || ssh.FingerprintSHA256(info.PublicKey) != ssh.FingerprintSHA256(want) {
				t.Fatalf("ReadPublic = %+v", info)
			}
		})
	}
}

func TestLoadWithPassphrase_noAskIsEncryptedError(t *testing.T) {
	for _, fx := range encryptedFixtures {
		_, _, _, err := LoadKeyMaterial(filepath.Join("testdata", fx.file))
		if !errors.Is(err, openssh.ErrEncryptedPrivateKey) {
			t.Errorf("%s: err = %v, want ErrEncryptedPrivateKey", fx.file, err)
		}
	}
}

func TestLoadWithPassphrase_retriesThenGivesUp(t *testing.T) {
	path := filepath.Join("testdata", "openssh_ed25519")
	calls := 0
	if _, _, _, err := LoadWithPassphrase(path, answer(&calls, "nope", fixturePassphrase)); err != nil {
		t.Fatalf("second try should work: %v", err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
	calls = 0
	_, _, _, err := LoadWithPassphrase(path, answer(&calls, "a", "b", "c", "d"))
	if !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("err = %v, want ErrWrongPassphrase", err)
	}
	if calls != MaxPassphraseAttempts {
		t.Fatalf("calls = %d, want %d", calls, MaxPassphraseAttempts)
	}
}

func TestLoadWithPassphrase_askErrorPassesThrough(t *testing.T) {
	cancel := errors.New("cancelled")
	_, _, _, err := LoadWithPassphrase(filepath.Join("testdata", "pem_rsa"), func(string) ([]byte, error) { return nil, cancel })
	if !errors.Is(err, cancel) {
		t.Fatalf("err = %v, want the ask error", err)
	}
}

func TestReadPublic_pemWithoutPub(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "pem_rsa"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "lonely")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPublic(path); !errors.Is(err, ErrNoPublicKey) {
		t.Fatalf("err = %v, want ErrNoPublicKey", err)
	}
}

func TestLoadWithPassphrase_ppkRoundTrip(t *testing.T) {
	path := filepath.Join("testdata", "openssh_ecdsa")
	calls := 0
	_, raw, signer, err := LoadWithPassphrase(path, answer(&calls, fixturePassphrase))
	if err != nil {
		t.Fatal(err)
	}
	data, err := ppk.Marshal(raw, "exported", []byte("new-pass"))
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "k.ppk")
	if err := os.WriteFile(out, data, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := ReadPublic(out)
	if err != nil || !info.Encrypted || info.Comment != "exported" || info.Format != FormatPPK {
		t.Fatalf("ReadPublic = %+v, %v", info, err)
	}
	calls = 0
	parsed, _, back, err := LoadWithPassphrase(out, answer(&calls, "new-pass"))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Comment != "exported" {
		t.Fatalf("comment = %q", parsed.Comment)
	}
	sig, err := back.Sign(rand.Reader, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.PublicKey().Verify([]byte("x"), sig); err != nil {
		t.Fatal(err)
	}
}

// TestLoad_puttygenFixtures reads every PPK file puttygen 0.81 wrote into
// testdata: versions 2 and 3, encrypted or not, for each algorithm sshush
// holds, and checks the key matches the OpenSSH public key puttygen exported.
func TestLoad_puttygenFixtures(t *testing.T) {
	for _, alg := range []string{"ed25519", "rsa", "ecdsa256", "ecdsa384", "ecdsa521"} {
		pubPath := filepath.Join("testdata", "ppk_"+alg+".v3.ppk")
		want := publicFromPub(t, pubPath)
		variants := []string{"v3", "v2", "v3-plain", "v2-plain"}
		if alg == "ed25519" {
			variants = append(variants, "argon2i")
		}
		for _, v := range variants {
			t.Run(alg+"/"+v, func(t *testing.T) {
				path := filepath.Join("testdata", "ppk_"+alg+"."+v+".ppk")
				encrypted := !strings.HasSuffix(v, "-plain")
				calls := 0
				parsed, _, signer, err := LoadWithPassphrase(path, answer(&calls, fixturePassphrase))
				if err != nil {
					t.Fatalf("LoadWithPassphrase: %v", err)
				}
				if wantCalls := map[bool]int{true: 1, false: 0}[encrypted]; calls != wantCalls {
					t.Fatalf("asked %d times, want %d", calls, wantCalls)
				}
				if parsed.Comment != "fixture-ppk-"+alg {
					t.Fatalf("comment = %q", parsed.Comment)
				}
				sig, err := signer.Sign(rand.Reader, []byte("data"))
				if err != nil {
					t.Fatal(err)
				}
				if err := want.Verify([]byte("data"), sig); err != nil {
					t.Fatalf("signature does not verify against puttygen's public key: %v", err)
				}
				info, err := ReadPublic(path)
				if err != nil || info.Encrypted != encrypted || info.Format != FormatPPK ||
					ssh.FingerprintSHA256(info.PublicKey) != ssh.FingerprintSHA256(want) {
					t.Fatalf("ReadPublic = %+v, %v", info, err)
				}
			})
		}
	}
}

func TestLoad_puttygenRejects(t *testing.T) {
	calls := 0
	_, _, _, err := LoadWithPassphrase(filepath.Join("testdata", "ppk_dsa.ppk"), answer(&calls, fixturePassphrase))
	if !errors.Is(err, ppk.ErrUnsupportedAlgorithm) {
		t.Fatalf("DSA: err = %v, want ErrUnsupportedAlgorithm", err)
	}
	calls = 0
	_, _, _, err = LoadWithPassphrase(filepath.Join("testdata", "ppk_ed25519.argon2d.ppk"), answer(&calls, fixturePassphrase))
	if err == nil || !strings.Contains(err.Error(), "Argon2d") {
		t.Fatalf("Argon2d: err = %v", err)
	}
	calls = 0
	_, _, _, err = LoadWithPassphrase(filepath.Join("testdata", "ppk_rsa.v2.ppk"), answer(&calls, "x", "y", "z"))
	if !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: err = %v", err)
	}
}
