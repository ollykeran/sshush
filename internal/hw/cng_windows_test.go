package hw

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"testing"
	"time"
	"unsafe"

	ssh "golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"
)

const softwareProvider = "Microsoft Software Key Storage Provider"

// The code that uses the TPM is run with keys in software, or with
// SSHUSH_TEST_TPM=1 with the TPM as well.
func TestCNG(t *testing.T) {
	provs := []string{softwareProvider}
	if os.Getenv("SSHUSH_TEST_TPM") != "" {
		provs = append(provs, platformProvider)
	}
	for _, prov := range provs {
		c := cng{prov}
		t.Cleanup(Use(Providers{TPM: c}))
		if err := c.Available(); err != nil {
			t.Fatal(err)
		}
		for _, alg := range []string{TPMECDSA, TPMRSA} {
			t.Run(prov+" "+alg, func(t *testing.T) {
				k, err := CreateTPM(alg, "")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = k.Delete() })
				algs := []string{""}
				if alg == TPMRSA && prov == softwareProvider {
					algs = append(algs, ssh.KeyAlgoRSASHA512)
				}
				for _, a := range algs {
					// Which verifies it.
					if _, err := (signer{k}).SignWithAlgorithm(nil, []byte("data"), a); err != nil {
						t.Errorf("%q: %v", a, err)
					}
				}
				if err := k.Delete(); err != nil {
					t.Fatal(err)
				}
				if _, err := (signer{k}).Sign(nil, []byte("data")); !errors.Is(err, ErrGone) {
					t.Errorf("deleted: %v", err)
				}
				if err := k.Delete(); err != nil {
					t.Errorf("deleted twice: %v", err)
				}
			})
		}
	}
}

type cngSigner struct {
	c    cng
	name string
	pub  crypto.PublicKey
}

func (s cngSigner) Public() crypto.PublicKey { return s.pub }
func (s cngSigner) Sign(_ io.Reader, digest []byte, o crypto.SignerOpts) ([]byte, error) {
	return s.c.Sign(s.name, digest, o.HashFunc())
}

// A certificate in a store in memory, whose key is in software, stands in for
// a smartcard's.
func TestCertificates(t *testing.T) {
	c := cng{softwareProvider}
	name := fmt.Sprintf("sshush-ssh-test-%d", time.Now().UnixNano())
	pub, err := c.Create(name, TPMRSA, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Delete(name) })
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "A card"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, cngSigner{c, name, pub})
	if err != nil {
		t.Fatal(err)
	}
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_MEMORY, 0, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CertCloseStore(store, 0)
	ctx, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING, &der[0], uint32(len(der)))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CertFreeCertificateContext(ctx)
	info := struct {
		container, provider *uint16
		typ, flags, n       uint32
		params              uintptr
		spec                uint32
	}{container: utf16Ptr(name), provider: utf16Ptr(softwareProvider)}
	if r, _, err := crypt32.NewProc("CertSetCertificateContextProperty").Call(uintptr(unsafe.Pointer(ctx)), certKeyProvInfo, 0, uintptr(unsafe.Pointer(&info))); r == 0 {
		t.Fatal(err)
	}
	if err := windows.CertAddCertificateContextToStore(store, ctx, windows.CERT_STORE_ADD_ALWAYS, nil); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(Use(Providers{Cards: certs{store: store}}))
	if list, err := ListCards(); err != nil || len(list) != 0 {
		t.Errorf("a key that is in no card is listed: %v %v", list, err)
	}
	Use(Providers{Cards: certs{store, softwareProvider}})
	list, err := ListCards()
	if err != nil || len(list) != 1 || list[0].Comment != "A card" {
		t.Fatalf("%v %v", list, err)
	}
	for _, alg := range []string{"", ssh.KeyAlgoRSASHA512} {
		if _, err := (signer{list[0].Key}).SignWithAlgorithm(nil, []byte("data"), alg); err != nil {
			t.Errorf("%q: %v", alg, err)
		}
	}
	gone := *list[0].Key
	gone.Thumbprint = "00"
	if _, err := (signer{&gone}).Sign(nil, []byte("data")); !errors.Is(err, ErrGone) {
		t.Errorf("no such card: %v", err)
	}
}

// The layout webauthn.h has, on the 64-bit Windows sshush is built for.
func TestWebAuthnStructures(t *testing.T) {
	for _, tc := range []struct {
		name      string
		got, want uintptr
	}{
		{"rp", unsafe.Sizeof(rpEntity{}), 32},
		{"user", unsafe.Sizeof(userEntity{}), 40},
		{"client data", unsafe.Sizeof(clientData{}), 24},
		{"cose", unsafe.Sizeof(coseParam{}), 24},
		{"credential", unsafe.Sizeof(credential{}), 24},
		{"make: timeout", unsafe.Offsetof(makeOptions{}.timeoutMS), 4},
		{"make: exclude", unsafe.Offsetof(makeOptions{}.exclude), 8},
		{"make: attachment", unsafe.Offsetof(makeOptions{}.attachment), 40},
		{"make: flags", unsafe.Offsetof(makeOptions{}.flags), 56},
		{"make: cancellation", unsafe.Offsetof(makeOptions{}.cancellation), 64},
		{"make", unsafe.Sizeof(makeOptions{}), 80},
		{"assert: u2f", unsafe.Offsetof(assertOptions{}.u2fAppID), 56},
		{"assert: cancellation", unsafe.Offsetof(assertOptions{}.cancellation), 72},
		{"assert", unsafe.Sizeof(assertOptions{}), 80},
		{"attestation", unsafe.Offsetof(attestation{}.authData), 24},
		{"assertion", unsafe.Offsetof(assertion{}.sig), 24},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, tc.got, tc.want)
		}
	}
	t.Logf("webauthn.dll API version %d, TPM version %d", WebAuthnVersion(), tpmVersion())
}
