package winhello

import (
	"bytes"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Protect encrypts secret with DPAPI, for the signed-in user. Every program
// they run can decrypt it, and no other user's can. entropy must be given
// again to [Unprotect], and is no secret.
func Protect(secret, entropy []byte) ([]byte, error) {
	if len(secret) == 0 {
		return nil, errors.New("nothing to protect")
	}
	in, with := blob(secret), blob(entropy)
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, &with, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, fmt.Errorf("protect with DPAPI: %w", err)
	}
	return takeBlob(out), nil
}

// Unprotect decrypts what [Protect] made.
func Unprotect(sealed, entropy []byte) ([]byte, error) {
	if len(sealed) == 0 {
		return nil, errors.New("nothing to unprotect")
	}
	in, with := blob(sealed), blob(entropy)
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, &with, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, fmt.Errorf("unprotect with DPAPI: %w", err)
	}
	return takeBlob(out), nil
}

func blob(b []byte) windows.DataBlob {
	return windows.DataBlob{Size: uint32(len(b)), Data: unsafe.SliceData(b)}
}

// takeBlob copies a blob Windows allocated, and wipes and frees it.
func takeBlob(b windows.DataBlob) []byte {
	data := unsafe.Slice(b.Data, b.Size)
	out := bytes.Clone(data)
	clear(data)
	_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(b.Data)))
	return out
}
