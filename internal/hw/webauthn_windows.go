package hw

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	goruntime "runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// webauthn.dll is called as it is, with no C in between: its structures are
// plain, versioned, and only added to.

var (
	webauthnDLL             = windows.NewLazySystemDLL("webauthn.dll")
	procAPIVersion          = webauthnDLL.NewProc("WebAuthNGetApiVersionNumber")
	procMakeCredential      = webauthnDLL.NewProc("WebAuthNAuthenticatorMakeCredential")
	procGetAssertion        = webauthnDLL.NewProc("WebAuthNAuthenticatorGetAssertion")
	procFreeAttestation     = webauthnDLL.NewProc("WebAuthNFreeCredentialAttestation")
	procFreeAssertion       = webauthnDLL.NewProc("WebAuthNFreeAssertion")
	procGetCancellationID   = webauthnDLL.NewProc("WebAuthNGetCancellationId")
	procCancelOperation     = webauthnDLL.NewProc("WebAuthNCancelCurrentOperation")
	procGetForegroundWindow = windows.NewLazySystemDLL("user32.dll").NewProc("GetForegroundWindow")
	procGetDesktopWindow    = windows.NewLazySystemDLL("user32.dll").NewProc("GetDesktopWindow")
)

const (
	attachAny           = 0
	attachCrossPlatform = 2

	verifyRequired    = 1
	verifyDiscouraged = 3

	attestNone = 1

	errInvalidData = 0x8007000d
	errTimedOut    = 0x800705b4
	nteExists      = 0x8009000f
	nteToken       = 0x80090030 // the device is not ready, or not plugged in
)

type (
	rpEntity struct {
		version        uint32
		id, name, icon *uint16
	}
	userEntity struct {
		version uint32
		idLen   uint32
		id      *byte
		name    *uint16
		icon    *uint16
		display *uint16
	}
	clientData struct {
		version uint32
		jsonLen uint32
		json    *byte
		hash    *uint16
	}
	coseParam struct {
		version uint32
		typ     *uint16
		alg     int32
	}
	coseParams struct {
		count uint32
		list  *coseParam
	}
	credential struct {
		version uint32
		idLen   uint32
		id      *byte
		typ     *uint16
	}
	credentials struct {
		count uint32
		list  *credential
	}
	extensions struct {
		count uint32
		list  uintptr
	}
	// makeOptions is version 3 of its structure.
	makeOptions struct {
		version      uint32
		timeoutMS    uint32
		exclude      credentials
		extensions   extensions
		attachment   uint32
		resident     int32
		verification uint32
		attestation  uint32
		flags        uint32
		cancellation *windows.GUID
		excludeList  uintptr
	}
	// assertOptions is version 3 of its structure, the first with a
	// cancellation ID.
	assertOptions struct {
		version      uint32
		timeoutMS    uint32
		allow        credentials
		extensions   extensions
		attachment   uint32
		verification uint32
		flags        uint32
		u2fAppID     *uint16
		u2fAppIDUsed *int32
		cancellation *windows.GUID
	}
	// The start of what the calls return, which is all that is read.
	attestation struct {
		version     uint32
		format      *uint16
		authDataLen uint32
		authData    *byte
	}
	assertion struct {
		version     uint32
		authDataLen uint32
		authData    *byte
		sigLen      uint32
		sig         *byte
	}
)

// webauthn is the security keys Windows knows.
type webauthn struct{}

// WebAuthnVersion is the version of webauthn.dll's API, or 0 when Windows has
// none.
func WebAuthnVersion() int {
	if procAPIVersion.Find() != nil {
		return 0
	}
	r, _, _ := procAPIVersion.Call()
	return int(uint32(r))
}

func (webauthn) Available() error {
	if WebAuthnVersion() == 0 {
		return fmt.Errorf("webauthn.dll: %w", ErrUnavailable)
	}
	return nil
}

func webauthnErr(r uintptr) error {
	switch uint32(r) {
	case 0:
		return nil
	case nteCancelled, errCancelled:
		return ErrCancelled
	case errTimedOut:
		return ErrTimeout
	case nteNotFound, nteToken, errInvalidData:
		return ErrGone
	case nteExists:
		return errors.New("the security key has that key already")
	case nteNotSupported:
		return errors.New("the security key cannot do that; it may not do ed25519-sk, PINs or resident keys")
	}
	return fmt.Errorf("Windows refused: error 0x%08x", uint32(r)) //nolint:staticcheck // a name
}

// window is what Windows' dialog is put over.
func window() uintptr {
	h, _, _ := procGetForegroundWindow.Call()
	if h == 0 {
		h, _, _ = procGetDesktopWindow.Call()
	}
	return h
}

// cancelAfter has the call made next cancelled once timeout is over, which is
// a limit that webauthn.dll itself only takes as advice.
func cancelAfter(timeout time.Duration) (id *windows.GUID, stop func()) {
	id = new(windows.GUID)
	if procGetCancellationID.Find() != nil || procCancelOperation.Find() != nil {
		return nil, func() {}
	}
	if r, _, _ := procGetCancellationID.Call(uintptr(unsafe.Pointer(id))); r != 0 {
		return nil, func() {}
	}
	t := time.AfterFunc(timeout, func() { procCancelOperation.Call(uintptr(unsafe.Pointer(id))) })
	return id, func() { t.Stop() }
}

func verification(verify bool) uint32 {
	if verify {
		return verifyRequired
	}
	return verifyDiscouraged
}

// The structures are pinned as a whole by p, since each points to others.

func (webauthn) Make(r MakeRequest) ([]byte, error) {
	var p goruntime.Pinner
	defer p.Unpin()
	str := func(s string) *uint16 {
		u, err := windows.UTF16PtrFromString(s)
		if err != nil {
			u = new(uint16)
		}
		p.Pin(u)
		return u
	}
	bin := func(b []byte) *byte { p.Pin(&b[0]); return &b[0] }
	userID := make([]byte, 32)
	if !r.Resident {
		if _, err := rand.Read(userID); err != nil {
			return nil, err
		}
	} // a resident key made anew replaces the old, as ssh-keygen's does
	user := r.User
	if user == "" {
		user = "sshush"
	}
	rp := &rpEntity{version: 1, id: str(r.Application), name: str(r.Application)}
	ue := &userEntity{version: 1, idLen: uint32(len(userID)), id: bin(userID), name: str(user), display: str(user)}
	param := &coseParam{version: 1, typ: str("public-key"), alg: int32(r.Alg)}
	p.Pin(param)
	params := &coseParams{1, param}
	client := &clientData{version: 1, jsonLen: uint32(len(r.Challenge)), json: bin(r.Challenge), hash: str("SHA-256")}
	cancel, stop := cancelAfter(r.Timeout)
	defer stop()
	o := &makeOptions{version: 3, timeoutMS: uint32(r.Timeout.Milliseconds()), attachment: attachCrossPlatform,
		verification: verification(r.Verify), attestation: attestNone, cancellation: cancel}
	if cancel != nil {
		p.Pin(cancel)
	}
	if r.Resident {
		o.resident = 1
	}
	var out *attestation
	h, _, _ := procMakeCredential.Call(window(), uintptr(unsafe.Pointer(rp)), uintptr(unsafe.Pointer(ue)), uintptr(unsafe.Pointer(params)),
		uintptr(unsafe.Pointer(client)), uintptr(unsafe.Pointer(o)), uintptr(unsafe.Pointer(&out)))
	if err := webauthnErr(h); err != nil {
		return nil, err
	}
	if out == nil {
		return nil, ErrGone
	}
	defer procFreeAttestation.Call(uintptr(unsafe.Pointer(out)))
	return bytes.Clone(unsafe.Slice(out.authData, out.authDataLen)), nil
}

func (webauthn) Assert(r AssertRequest) ([]byte, []byte, error) {
	if len(r.Handle) == 0 || len(r.Message) == 0 {
		return nil, nil, ErrGone
	}
	var p goruntime.Pinner
	defer p.Unpin()
	str := func(s string) *uint16 {
		u, err := windows.UTF16PtrFromString(s)
		if err != nil {
			u = new(uint16)
		}
		p.Pin(u)
		return u
	}
	bin := func(b []byte) *byte { p.Pin(&b[0]); return &b[0] }
	cred := &credential{version: 1, idLen: uint32(len(r.Handle)), id: bin(r.Handle), typ: str("public-key")}
	p.Pin(cred)
	// Windows hashes it, which makes what is signed OpenSSH's.
	client := &clientData{version: 1, jsonLen: uint32(len(r.Message)), json: bin(r.Message), hash: str("SHA-256")}
	cancel, stop := cancelAfter(r.Timeout)
	defer stop()
	o := &assertOptions{version: 3, timeoutMS: uint32(r.Timeout.Milliseconds()), allow: credentials{1, cred},
		attachment: attachAny, verification: verification(r.Verify), cancellation: cancel}
	if cancel != nil {
		p.Pin(cancel)
	}
	var out *assertion
	h, _, _ := procGetAssertion.Call(window(), uintptr(unsafe.Pointer(str(r.Application))), uintptr(unsafe.Pointer(client)),
		uintptr(unsafe.Pointer(o)), uintptr(unsafe.Pointer(&out)))
	if err := webauthnErr(h); err != nil {
		return nil, nil, err
	}
	if out == nil {
		return nil, nil, ErrGone
	}
	defer procFreeAssertion.Call(uintptr(unsafe.Pointer(out)))
	return bytes.Clone(unsafe.Slice(out.authData, out.authDataLen)), bytes.Clone(unsafe.Slice(out.sig, out.sigLen)), nil
}
