package winhello

import (
	"errors"
	"fmt"
	goruntime "runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Where Windows Hello is not set up there may still be a TPM. A key in it can
// be given a PIN of its own, which Windows asks for whenever it is used.

var (
	ncrypt                        = windows.NewLazySystemDLL("ncrypt.dll")
	procNCryptOpenStorageProvider = ncrypt.NewProc("NCryptOpenStorageProvider")
	procNCryptCreatePersistedKey  = ncrypt.NewProc("NCryptCreatePersistedKey")
	procNCryptOpenKey             = ncrypt.NewProc("NCryptOpenKey")
	procNCryptSetProperty         = ncrypt.NewProc("NCryptSetProperty")
	procNCryptFinalizeKey         = ncrypt.NewProc("NCryptFinalizeKey")
	procNCryptEncrypt             = ncrypt.NewProc("NCryptEncrypt")
	procNCryptDecrypt             = ncrypt.NewProc("NCryptDecrypt")
	procNCryptDeleteKey           = ncrypt.NewProc("NCryptDeleteKey")
	procNCryptFreeObject          = ncrypt.NewProc("NCryptFreeObject")
)

const (
	platformProvider = "Microsoft Platform Crypto Provider"

	ncryptOverwriteKey = 0x80
	ncryptPadOAEP      = 4
	// Ask for the PIN whenever the key is used, not once for each process.
	uiForceHighProtection = 2

	nteBadKeyset     = 0x80090016
	nteNotFound      = 0x80090011
	nteUserCancelled = 0x80090036
	errCancelled     = 0x800704c7
)

type uiPolicy struct {
	version       uint32
	flags         uint32
	creationTitle *uint16
	friendlyName  *uint16
	description   *uint16
}

type oaepInfo struct {
	alg      *uint16
	label    *byte
	labelLen uint32
}

func ncryptErr(what string, r uintptr) error {
	switch uint32(r) {
	case 0:
		return nil
	case nteBadKeyset, nteNotFound:
		return fmt.Errorf("%s: %w", what, errNoTPMKey)
	case nteUserCancelled, errCancelled:
		return fmt.Errorf("%s: cancelled", what)
	}
	return fmt.Errorf("%s: error 0x%08x", what, uint32(r))
}

var errNoTPMKey = errors.New("the TPM no longer has the key")

func utf16Ptr(s string) *uint16 {
	p, _ := windows.UTF16PtrFromString(s) // only constants, and names of hex digits
	return p
}

func withProvider(f func(prov uintptr) error) error {
	var prov uintptr
	r, _, _ := procNCryptOpenStorageProvider.Call(uintptr(unsafe.Pointer(&prov)), uintptr(unsafe.Pointer(utf16Ptr(platformProvider))), 0)
	if r != 0 {
		return fmt.Errorf("%w (there is no TPM: error 0x%08x)", ErrUnavailable, uint32(r))
	}
	defer procNCryptFreeObject.Call(prov)
	return f(prov)
}

// TPMAvailable reports whether there is a TPM to keep keys, or why not.
func TPMAvailable() error { return withProvider(func(uintptr) error { return nil }) }

// TPMSeal encrypts secret with a new TPM key called name, in place of any
// there is. Windows asks the user to choose a PIN for it.
func TPMSeal(name string, secret []byte) ([]byte, error) { return tpmSeal(name, secret, true) }

func tpmSeal(name string, secret []byte, ask bool) ([]byte, error) {
	var sealed []byte
	err := withProvider(func(prov uintptr) error {
		var key uintptr
		r, _, _ := procNCryptCreatePersistedKey.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(utf16Ptr("RSA"))),
			uintptr(unsafe.Pointer(utf16Ptr(name))), 0, ncryptOverwriteKey)
		if err := ncryptErr("make a TPM key", r); err != nil {
			return err
		}
		defer procNCryptFreeObject.Call(key)
		bits := uint32(2048)
		r, _, _ = procNCryptSetProperty.Call(key, uintptr(unsafe.Pointer(utf16Ptr("Length"))), uintptr(unsafe.Pointer(&bits)), unsafe.Sizeof(bits), 0)
		if err := ncryptErr("make a TPM key", r); err != nil {
			return err
		}
		if ask {
			p := uiPolicy{version: 1, flags: uiForceHighProtection, creationTitle: utf16Ptr("sshush"),
				friendlyName: utf16Ptr("sshush vault"), description: utf16Ptr("Unlocks your sshush vault on this PC.")}
			r, _, _ = procNCryptSetProperty.Call(key, uintptr(unsafe.Pointer(utf16Ptr("UI Policy"))), uintptr(unsafe.Pointer(&p)), unsafe.Sizeof(p), 0)
			goruntime.KeepAlive(p)
			if err := ncryptErr("give the TPM key a PIN", r); err != nil {
				return err
			}
		}
		r, _, _ = procNCryptFinalizeKey.Call(key, 0)
		if err := ncryptErr("make a TPM key", r); err != nil {
			return err
		}
		var err error
		sealed, err = oaep(procNCryptEncrypt, key, secret, "encrypt with the TPM key")
		return err
	})
	return sealed, err
}

// TPMOpen decrypts what TPMSeal made with the key called name. Windows asks
// the user for its PIN.
func TPMOpen(name string, sealed []byte) ([]byte, error) {
	var secret []byte
	err := withTPMKey(name, func(key uintptr) error {
		var err error
		secret, err = oaep(procNCryptDecrypt, key, sealed, "unlock with the TPM key")
		return err
	})
	return secret, err
}

// TPMDelete deletes the TPM key called name. One that is not there is no error.
func TPMDelete(name string) error {
	err := withProvider(func(prov uintptr) error {
		var key uintptr
		r, _, _ := procNCryptOpenKey.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(utf16Ptr(name))), 0, 0)
		if err := ncryptErr("open the TPM key", r); err != nil {
			return err
		}
		r, _, _ = procNCryptDeleteKey.Call(key, 0) // which frees it
		if r != 0 {
			procNCryptFreeObject.Call(key)
		}
		return ncryptErr("delete the TPM key", r)
	})
	if errors.Is(err, errNoTPMKey) {
		return nil
	}
	return err
}

func withTPMKey(name string, f func(key uintptr) error) error {
	return withProvider(func(prov uintptr) error {
		var key uintptr
		r, _, _ := procNCryptOpenKey.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(utf16Ptr(name))), 0, 0)
		if err := ncryptErr("open the TPM key", r); err != nil {
			return err
		}
		defer procNCryptFreeObject.Call(key)
		return f(key)
	})
}

// oaep runs NCryptEncrypt or NCryptDecrypt, with OAEP and SHA-256.
func oaep(proc *windows.LazyProc, key uintptr, in []byte, what string) ([]byte, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("%s: nothing to work on", what)
	}
	pad := oaepInfo{alg: utf16Ptr("SHA256")}
	out := make([]byte, 512) // more than either makes with a 2048-bit key
	var n uint32
	r, _, _ := proc.Call(key, uintptr(unsafe.Pointer(&in[0])), uintptr(len(in)), uintptr(unsafe.Pointer(&pad)),
		uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)), uintptr(unsafe.Pointer(&n)), ncryptPadOAEP)
	goruntime.KeepAlive(pad)
	if err := ncryptErr(what, r); err != nil {
		return nil, err
	}
	return out[:n], nil
}
