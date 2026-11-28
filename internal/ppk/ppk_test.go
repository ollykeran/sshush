package ppk

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"

	ssh "golang.org/x/crypto/ssh"
)

func testKeys(t *testing.T) map[string]any {
	t.Helper()
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{"ed25519": ed, "rsa": r}
	for name, c := range map[string]elliptic.Curve{"p256": elliptic.P256(), "p384": elliptic.P384(), "p521": elliptic.P521()} {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		out["ecdsa-"+name] = k
	}
	return out
}

func checkSigns(t *testing.T, key any, pub ssh.PublicKey) {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("sign me")
	sig, err := signer.Sign(rand.Reader, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
}

func TestMarshalParseRoundTrip(t *testing.T) {
	for name, key := range testKeys(t) {
		for _, pass := range []string{"", "correct horse"} {
			t.Run(name+"/pass="+pass, func(t *testing.T) {
				data, err := Marshal(key, "me@host", []byte(pass))
				if err != nil {
					t.Fatalf("Marshal: %v", err)
				}
				if !IsPPK(data) {
					t.Fatal("IsPPK = false")
				}
				pubOnly, err := ParsePublic(data)
				if err != nil {
					t.Fatalf("ParsePublic: %v", err)
				}
				if pubOnly.Encrypted != (pass != "") || pubOnly.Comment != "me@host" {
					t.Fatalf("ParsePublic = %+v", pubOnly)
				}
				got, err := Parse(data, []byte(pass))
				if err != nil {
					t.Fatalf("Parse: %v", err)
				}
				if got.Version != 3 || got.Comment != "me@host" {
					t.Fatalf("Parse = version %d comment %q", got.Version, got.Comment)
				}
				want, _ := ssh.NewSignerFromKey(key)
				if !bytes.Equal(got.PublicKey.Marshal(), want.PublicKey().Marshal()) {
					t.Fatal("public key differs")
				}
				checkSigns(t, got.PrivateKey, want.PublicKey())
				if pass != "" {
					if _, err := Parse(data, nil); !errors.Is(err, ErrPassphraseRequired) {
						t.Fatalf("no passphrase: err = %v", err)
					}
					if _, err := Parse(data, []byte("wrong")); !errors.Is(err, ErrWrongPassphrase) {
						t.Fatalf("wrong passphrase: err = %v", err)
					}
				}
			})
		}
	}
}

func TestParseDetectsTampering(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	data, err := Marshal(ed, "original", nil)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(data, []byte("Comment: original"), []byte("Comment: changed!"), 1)
	if _, err := Parse(tampered, nil); !errors.Is(err, ErrBadMAC) {
		t.Fatalf("err = %v, want ErrBadMAC", err)
	}
}

func TestParseCRLF(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	data, err := Marshal(ed, "c", []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	crlf := []byte(strings.ReplaceAll(string(data), "\n", "\r\n"))
	if _, err := Parse(crlf, []byte("pw")); err != nil {
		t.Fatalf("Parse CRLF: %v", err)
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"not ppk":  "-----BEGIN OPENSSH PRIVATE KEY-----\n",
		"v1":       "PuTTY-User-Key-File-1: ssh-rsa\n",
		"dsa":      "PuTTY-User-Key-File-3: ssh-dss\nEncryption: none\nComment: x\nPublic-Lines: 0\nPrivate-Lines: 0\nPrivate-MAC: 00\n",
		"ed448":    "PuTTY-User-Key-File-3: ssh-ed448\nEncryption: none\nComment: x\nPublic-Lines: 0\nPrivate-Lines: 0\nPrivate-MAC: 00\n",
		"argon2d":  "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\nComment: x\nPublic-Lines: 0\nKey-Derivation: Argon2d\nArgon2-Memory: 8192\nArgon2-Passes: 1\nArgon2-Parallelism: 1\nArgon2-Salt: 00\nPrivate-Lines: 0\nPrivate-MAC: 00\n",
		"huge mem": "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\nComment: x\nPublic-Lines: 0\nKey-Derivation: Argon2id\nArgon2-Memory: 99999999\nArgon2-Passes: 1\nArgon2-Parallelism: 1\nArgon2-Salt: 00\nPrivate-Lines: 0\nPrivate-MAC: 00\n",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(in), []byte("pw")); err == nil {
				t.Fatal("Parse succeeded")
			}
		})
	}
	if _, err := Parse([]byte(cases["dsa"]), nil); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("dsa: err = %v, want ErrUnsupportedAlgorithm", err)
	}
}
