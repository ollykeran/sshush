package hw

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	goruntime "runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ncrypt                = windows.NewLazySystemDLL("ncrypt.dll")
	procOpenProvider      = ncrypt.NewProc("NCryptOpenStorageProvider")
	procCreateKey         = ncrypt.NewProc("NCryptCreatePersistedKey")
	procOpenKey           = ncrypt.NewProc("NCryptOpenKey")
	procSetProperty       = ncrypt.NewProc("NCryptSetProperty")
	procFinalizeKey       = ncrypt.NewProc("NCryptFinalizeKey")
	procExportKey         = ncrypt.NewProc("NCryptExportKey")
	procSignHash          = ncrypt.NewProc("NCryptSignHash")
	procDeleteKey         = ncrypt.NewProc("NCryptDeleteKey")
	procFreeObject        = ncrypt.NewProc("NCryptFreeObject")
	crypt32               = windows.NewLazySystemDLL("crypt32.dll")
	procGetCertProperty   = crypt32.NewProc("CertGetCertificateContextProperty")
	tbs                   = windows.NewLazySystemDLL("tbs.dll")
	procTbsiGetDeviceInfo = tbs.NewProc("Tbsi_GetDeviceInfo")
)

const (
	platformProvider = "Microsoft Platform Crypto Provider"
	cardProvider     = "Microsoft Smart Card Key Storage Provider"
	cardLegacy       = "Microsoft Base Smart Card Crypto Provider"

	padPKCS1 = 2
	// Ask for the PIN whenever the key is used, not once for each process.
	uiForceHighProtection = 2

	magicECDSAP256 = 0x31534345 // ECS1
	magicRSA       = 0x31415352 // RSA1

	nteBadKeyset    = 0x80090016
	nteNotFound     = 0x80090011
	nteNotSupported = 0x80090029
	nteBadAlgID     = 0x80090008
	nteCancelled    = 0x80090036
	errCancelled    = 0x800704c7
	cardCancelled   = 0x8010006e
	cardRemoved     = 0x80100069
	cardNone        = 0x8010000c

	certKeyProvInfo = 2
	onlyNCryptKey   = 0x40000
)

func system() Providers {
	return Providers{FIDO: webauthn{}, TPM: cng{platformProvider}, Cards: certs{}}
}

func ncryptErr(what string, r uintptr) error {
	switch uint32(r) {
	case 0:
		return nil
	case nteBadKeyset, nteNotFound, cardNone, cardRemoved:
		return fmt.Errorf("%s: %w", what, ErrGone)
	case nteCancelled, errCancelled, cardCancelled:
		return fmt.Errorf("%s: %w", what, ErrCancelled)
	case nteNotSupported, nteBadAlgID:
		return fmt.Errorf("%s: the device cannot do that with this kind of key or hash", what)
	}
	return fmt.Errorf("%s: error 0x%08x", what, uint32(r))
}

func utf16Ptr(s string) *uint16 {
	p, _ := windows.UTF16PtrFromString(s) // constants, and names of hex digits
	return p
}

// cng is the keys of a CNG key storage provider.
type cng struct{ provider string }

func (c cng) Available() error {
	if c.provider == platformProvider {
		if v := tpmVersion(); v != 2 {
			return fmt.Errorf("TPM 2.0: %w", ErrUnavailable)
		}
	}
	return c.with(func(uintptr) error { return nil })
}

// tpmVersion is the version of the TPM, or 0 when there is none.
func tpmVersion() int {
	if procTbsiGetDeviceInfo.Find() != nil {
		return 0
	}
	var info struct{ structVersion, tpmVersion, interfaceType, revision uint32 }
	if r, _, _ := procTbsiGetDeviceInfo.Call(unsafe.Sizeof(info), uintptr(unsafe.Pointer(&info))); r != 0 {
		return 0
	}
	return int(info.tpmVersion)
}

func (c cng) with(f func(prov uintptr) error) error {
	var prov uintptr
	r, _, _ := procOpenProvider.Call(uintptr(unsafe.Pointer(&prov)), uintptr(unsafe.Pointer(utf16Ptr(c.provider))), 0)
	if r != 0 {
		return fmt.Errorf("%s: %w (error 0x%08x)", c.provider, ErrUnavailable, uint32(r))
	}
	defer procFreeObject.Call(prov)
	return f(prov)
}

func (c cng) withKey(name string, f func(key uintptr) error) error {
	return c.with(func(prov uintptr) error {
		var key uintptr
		r, _, _ := procOpenKey.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(utf16Ptr(name))), 0, 0)
		if err := ncryptErr("open the key", r); err != nil {
			return err
		}
		defer procFreeObject.Call(key)
		return f(key)
	})
}

type uiPolicy struct {
	version       uint32
	flags         uint32
	creationTitle *uint16
	friendlyName  *uint16
	description   *uint16
}

func (c cng) Create(name, algorithm string, pin bool) (pub crypto.PublicKey, err error) {
	err = c.with(func(prov uintptr) error {
		var key uintptr
		r, _, _ := procCreateKey.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(utf16Ptr(algorithm))), uintptr(unsafe.Pointer(utf16Ptr(name))), 0, 0)
		if err := ncryptErr("make the key", r); err != nil {
			return err
		}
		defer procFreeObject.Call(key)
		if algorithm == TPMRSA {
			bits := uint32(2048)
			r, _, _ = procSetProperty.Call(key, uintptr(unsafe.Pointer(utf16Ptr("Length"))), uintptr(unsafe.Pointer(&bits)), unsafe.Sizeof(bits), 0)
			if err := ncryptErr("make the key", r); err != nil {
				return err
			}
		}
		if pin {
			p := uiPolicy{version: 1, flags: uiForceHighProtection, creationTitle: utf16Ptr("sshush"),
				friendlyName: utf16Ptr("sshush SSH key"), description: utf16Ptr("Signs you in to servers with a key in this PC's TPM.")}
			r, _, _ = procSetProperty.Call(key, uintptr(unsafe.Pointer(utf16Ptr("UI Policy"))), uintptr(unsafe.Pointer(&p)), unsafe.Sizeof(p), 0)
			goruntime.KeepAlive(p)
			if err := ncryptErr("give the key a PIN", r); err != nil {
				return err
			}
		}
		r, _, _ = procFinalizeKey.Call(key, 0)
		if err := ncryptErr("make the key", r); err != nil {
			return err
		}
		var err error
		pub, err = exportPublic(key)
		return err
	})
	if err != nil {
		_ = c.Delete(name) // if it got that far
	}
	return pub, err
}

func exportPublic(key uintptr) (crypto.PublicKey, error) {
	b := make([]byte, 2048)
	var n uint32
	r, _, _ := procExportKey.Call(key, 0, uintptr(unsafe.Pointer(utf16Ptr("PUBLICBLOB"))), 0,
		uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), uintptr(unsafe.Pointer(&n)), 0)
	if err := ncryptErr("read the public key", r); err != nil {
		return nil, err
	}
	return parsePublicBlob(b[:n])
}

// parsePublicBlob reads a BCRYPT_ECCKEY_BLOB or BCRYPT_RSAKEY_BLOB.
func parsePublicBlob(b []byte) (crypto.PublicKey, error) {
	bad := errors.New("the public key does not parse")
	if len(b) < 8 {
		return nil, bad
	}
	u32 := func(i int) int { return int(binary.LittleEndian.Uint32(b[i:])) }
	switch u32(0) {
	case magicECDSAP256:
		if u32(4) != 32 || len(b) != 8+64 {
			return nil, bad
		}
		return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{4}, b[8:]...))
	case magicRSA:
		if len(b) < 24 {
			return nil, bad
		}
		e, m := u32(8), u32(12)
		if e < 1 || e > 4 || m < 1 || m > 2048 || len(b) != 24+e+m {
			return nil, bad
		}
		exp := new(big.Int).SetBytes(b[24 : 24+e])
		return &rsa.PublicKey{E: int(exp.Int64()), N: new(big.Int).SetBytes(b[24+e:])}, nil
	}
	return nil, bad
}

func (c cng) Sign(name string, digest []byte, hash crypto.Hash) (sig []byte, err error) {
	err = c.withKey(name, func(key uintptr) error {
		group, err := keyGroup(key)
		if err != nil {
			return err
		}
		sig, err = signHash(key, digest, hash, group == "RSA")
		return err
	})
	return sig, err
}

// keyGroup is the family of algorithms key is of, such as "RSA".
func keyGroup(key uintptr) (string, error) {
	var b [64]uint16
	var n uint32
	r, _, _ := ncrypt.NewProc("NCryptGetProperty").Call(key, uintptr(unsafe.Pointer(utf16Ptr("Algorithm Group"))),
		uintptr(unsafe.Pointer(&b[0])), unsafe.Sizeof(b), uintptr(unsafe.Pointer(&n)), 0)
	if err := ncryptErr("read what kind of key it is", r); err != nil {
		return "", err
	}
	return windows.UTF16ToString(b[:]), nil
}

func signHash(key uintptr, digest []byte, hash crypto.Hash, isRSA bool) ([]byte, error) {
	var pad unsafe.Pointer
	var flags uintptr
	if isRSA {
		alg := map[crypto.Hash]string{crypto.SHA256: "SHA256", crypto.SHA384: "SHA384", crypto.SHA512: "SHA512"}[hash]
		info := &struct{ alg *uint16 }{utf16Ptr(alg)}
		defer goruntime.KeepAlive(info)
		pad, flags = unsafe.Pointer(info), padPKCS1
	}
	out := make([]byte, 1024) // more than any key's
	var n uint32
	r, _, _ := procSignHash.Call(key, uintptr(pad), uintptr(unsafe.Pointer(&digest[0])), uintptr(len(digest)),
		uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)), uintptr(unsafe.Pointer(&n)), flags)
	if err := ncryptErr("sign", r); err != nil {
		if isRSA && hash == crypto.SHA512 && (uint32(r) == nteNotSupported || uint32(r) == nteBadAlgID) {
			return nil, fmt.Errorf("%w; set 'PubkeyAcceptedAlgorithms rsa-sha2-256' for the host, or use an ECDSA key", err)
		}
		return nil, err
	}
	return out[:n], nil
}

func (c cng) Delete(name string) error {
	err := c.with(func(prov uintptr) error {
		var key uintptr
		r, _, _ := procOpenKey.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(utf16Ptr(name))), 0, 0)
		if err := ncryptErr("open the key", r); err != nil {
			return err
		}
		r, _, _ = procDeleteKey.Call(key, 0) // which frees it
		if r != 0 {
			procFreeObject.Call(key)
		}
		return ncryptErr("delete the key", r)
	})
	if errors.Is(err, ErrGone) {
		return nil
	}
	return err
}

// certs is the user's certificates whose keys are in smartcards. A test has
// them in a store, and with a provider, of its own.
type certs struct {
	store    windows.Handle
	provider string
}

func (c certs) Available() error { return nil }

func (c certs) each(f func(ctx *windows.CertContext, cert *x509.Certificate) (stop bool, err error)) error {
	store := c.store
	if store == 0 {
		var err error
		store, err = windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0,
			windows.CERT_SYSTEM_STORE_CURRENT_USER|windows.CERT_STORE_READONLY_FLAG|windows.CERT_STORE_OPEN_EXISTING_FLAG, uintptr(unsafe.Pointer(utf16Ptr("MY"))))
		if err != nil {
			return fmt.Errorf("open your certificates: %w", err)
		}
		defer windows.CertCloseStore(store, 0)
	}
	var ctx *windows.CertContext
	for {
		ctx, _ = windows.CertEnumCertificatesInStore(store, ctx) // which frees the last
		if ctx == nil {
			return nil
		}
		if p := keyProvider(ctx); p != cardProvider && p != cardLegacy && (c.provider == "" || p != c.provider) {
			continue
		}
		cert, err := x509.ParseCertificate(append([]byte(nil), unsafe.Slice(ctx.EncodedCert, ctx.Length)...))
		if err != nil {
			continue
		}
		if stop, err := f(ctx, cert); stop || err != nil {
			_ = windows.CertFreeCertificateContext(ctx)
			return err
		}
	}
}

// keyProvider names the provider of ctx's private key, or "".
func keyProvider(ctx *windows.CertContext) string {
	var n uint32
	if r, _, _ := procGetCertProperty.Call(uintptr(unsafe.Pointer(ctx)), certKeyProvInfo, 0, uintptr(unsafe.Pointer(&n))); r == 0 || n == 0 {
		return ""
	}
	// As pointers: the structure has some, into what follows it.
	b := make([]uintptr, (uintptr(n)+unsafe.Sizeof(uintptr(0))-1)/unsafe.Sizeof(uintptr(0)))
	if r, _, _ := procGetCertProperty.Call(uintptr(unsafe.Pointer(ctx)), certKeyProvInfo, uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n))); r == 0 {
		return ""
	}
	info := (*struct{ container, provider *uint16 })(unsafe.Pointer(&b[0]))
	name := windows.UTF16PtrToString(info.provider)
	goruntime.KeepAlive(b)
	return name
}

func (c certs) List() ([]Card, error) {
	var out []Card
	err := c.each(func(_ *windows.CertContext, cert *x509.Certificate) (bool, error) {
		subject := cert.Subject.CommonName
		if subject == "" {
			subject = cert.Subject.String()
		}
		out = append(out, Card{thumbprintOf(cert), subject, cert.PublicKey})
		return false, nil
	})
	return out, err
}

func thumbprintOf(cert *x509.Certificate) string { return fmt.Sprintf("%X", sha1.Sum(cert.Raw)) }

func (c certs) Sign(thumbprint string, digest []byte, hash crypto.Hash) (sig []byte, err error) {
	found := false
	err = c.each(func(ctx *windows.CertContext, cert *x509.Certificate) (bool, error) {
		if thumbprintOf(cert) != thumbprint {
			return false, nil
		}
		found = true
		var key windows.Handle
		var spec uint32
		var free bool
		// With no window of its own for it, Windows asks for the PIN itself.
		if err := windows.CryptAcquireCertificatePrivateKey(ctx, onlyNCryptKey, nil, &key, &spec, &free); err != nil {
			var errno windows.Errno
			if errors.As(err, &errno) {
				return true, ncryptErr("open the smartcard's key", uintptr(errno))
			}
			return true, err
		}
		if free {
			defer procFreeObject.Call(uintptr(key))
		}
		_, isRSA := cert.PublicKey.(*rsa.PublicKey)
		var err error
		sig, err = signHash(uintptr(key), digest, hash, isRSA)
		return true, err
	})
	if err == nil && !found {
		err = ErrGone
	}
	return sig, err
}
