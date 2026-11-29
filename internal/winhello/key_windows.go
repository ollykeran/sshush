package winhello

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The Windows Runtime's KeyCredentialManager makes keys, in the TPM where
// there is one, that sign only once Windows Hello has made sure of the user.
// They belong to the user on this PC; a program that is not packaged shares
// them with every other such program of theirs, and Hello's prompt is what
// stands between the two.

var (
	iidKeyManager   = windows.GUID{Data1: 0x6aac468b, Data2: 0x0ef1, Data3: 0x4ce0, Data4: [8]byte{0x82, 0x90, 0x41, 0x06, 0xda, 0x6a, 0x63, 0xb5}}
	iidCryptoBuffer = windows.GUID{Data1: 0x320b7e22, Data2: 0x3cb0, Data3: 0x4cdf, Data4: [8]byte{0x86, 0x63, 0x1d, 0x28, 0x91, 0x00, 0x65, 0xeb}}

	user32                  = windows.NewLazySystemDLL("user32.dll")
	procFindWindowW         = user32.NewProc("FindWindowW")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
)

const (
	keyManagerClass   = "Windows.Security.Credentials.KeyCredentialManager"
	cryptoBufferClass = "Windows.Security.Cryptography.CryptographicBuffer"

	slotIsSupported   = 6 // IKeyCredentialManagerStatics
	slotRequestCreate = 8
	slotOpen          = 9
	slotDelete        = 10
	slotCredential    = 6 // IKeyCredentialRetrievalResult
	slotStatus        = 7 // and IKeyCredentialOperationResult
	slotPublicKey     = 7 // IKeyCredential
	slotRequestSign   = 9
	slotSignature     = 6 // IKeyCredentialOperationResult
	slotFromBytes     = 9 // ICryptographicBufferStatics
	slotToBytes       = 10

	replaceExisting = 0

	keySuccess  = 0
	keyNotFound = 2
)

// ErrNoKey reports that there is no such key: it was deleted, or Windows Hello
// was set up anew since it was made.
var ErrNoKey = errors.New("Windows Hello no longer has the key") //nolint:staticcheck // a name

func keyStatus(s int32) error {
	switch s {
	case keySuccess:
		return nil
	case keyNotFound:
		return ErrNoKey
	}
	return fmt.Errorf("Windows Hello: %s", reason(s, "", "unknown error", "", "cancelled", "you chose to use a password", "the key exists already", "the security device is locked")) //nolint:staticcheck // a name
}

// KeyAvailable reports whether Windows Hello can keep keys, or why not.
func KeyAvailable() error {
	return withKeyManager(func(m object) error {
		var op object
		if err := m.call(slotIsSupported, uintptr(unsafe.Pointer(&op))); err != nil {
			return err
		}
		defer op.release()
		if err := finish(op, nil); err != nil {
			return err
		}
		var yes byte
		if err := op.call(slotAsyncOpGetResults, uintptr(unsafe.Pointer(&yes))); err != nil {
			return err
		}
		if yes == 0 {
			return fmt.Errorf("%w (it is not set up)", ErrUnavailable)
		}
		return nil
	})
}

// CreateKey makes the key called name, in place of any there is, once Windows
// Hello has made sure of the user.
func CreateKey(name string) error {
	return withKeyManager(func(m object) error {
		h, err := hstring(name)
		if err != nil {
			return err
		}
		defer procWindowsDeleteString.Call(h)
		var op object
		if err := m.call(slotRequestCreate, h, replaceExisting, uintptr(unsafe.Pointer(&op))); err != nil {
			return err
		}
		defer op.release()
		res, err := awaitObject(op, bringForward())
		if err != nil {
			return err
		}
		defer res.release()
		return statusOf(res)
	})
}

// Sign signs challenge with the key called name, once Windows Hello has made
// sure of the user. The signature is the same each time: it is checked to be
// the RSA PKCS #1 v1.5 signature with SHA-256 by the key, and of those there
// is one.
func Sign(name string, challenge []byte) ([]byte, error) {
	var sig []byte
	err := withKeyManager(func(m object) error {
		cred, err := openKey(m, name)
		if err != nil {
			return err
		}
		defer cred.release()

		var pub object
		if err := cred.call(slotPublicKey, uintptr(unsafe.Pointer(&pub))); err != nil {
			return err
		}
		defer pub.release()
		spki, err := bufferBytes(pub)
		if err != nil {
			return err
		}

		in, err := newBuffer(challenge)
		if err != nil {
			return err
		}
		defer in.release()
		var op object
		if err := cred.call(slotRequestSign, uintptr(in.p), uintptr(unsafe.Pointer(&op))); err != nil {
			return err
		}
		defer op.release()
		res, err := awaitObject(op, bringForward())
		if err != nil {
			return err
		}
		defer res.release()
		if err := statusOf(res); err != nil {
			return err
		}
		var out object
		if err := res.call(slotSignature, uintptr(unsafe.Pointer(&out))); err != nil {
			return err
		}
		defer out.release()
		s, err := bufferBytes(out)
		if err != nil {
			return err
		}
		if err := checkSignature(spki, challenge, s); err != nil {
			clear(s)
			return err
		}
		sig = s
		return nil
	})
	return sig, err
}

// checkSignature reports whether sig is the one signature of challenge there
// is by the key spki.
func checkSignature(spki, challenge, sig []byte) error {
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return fmt.Errorf("Windows Hello: read the public key: %w", err) //nolint:staticcheck // a name
	}
	key, ok := pub.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("Windows Hello made a %T, and only an RSA key signs alike each time", pub) //nolint:staticcheck // a name
	}
	sum := sha256.Sum256(challenge)
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig) != nil {
		return errors.New("Windows Hello made a signature that may not be alike each time") //nolint:staticcheck // a name
	}
	return nil
}

// DeleteKey deletes the key called name. One that is not there is no error.
func DeleteKey(name string) error {
	return withKeyManager(func(m object) error {
		// Deleting one that is not there fails without saying so.
		cred, err := openKey(m, name)
		if errors.Is(err, ErrNoKey) {
			return nil
		}
		if err != nil {
			return err
		}
		cred.release()
		h, err := hstring(name)
		if err != nil {
			return err
		}
		defer procWindowsDeleteString.Call(h)
		var op object
		if err := m.call(slotDelete, h, uintptr(unsafe.Pointer(&op))); err != nil {
			return err
		}
		defer op.release()
		return finish(op, nil)
	})
}

func openKey(m object, name string) (object, error) {
	h, err := hstring(name)
	if err != nil {
		return object{}, err
	}
	defer procWindowsDeleteString.Call(h)
	var op object
	if err := m.call(slotOpen, h, uintptr(unsafe.Pointer(&op))); err != nil {
		return object{}, err
	}
	defer op.release()
	res, err := awaitObject(op, nil)
	if err != nil {
		return object{}, err
	}
	defer res.release()
	if err := statusOf(res); err != nil {
		return object{}, err
	}
	var cred object
	if err := res.call(slotCredential, uintptr(unsafe.Pointer(&cred))); err != nil {
		return object{}, err
	}
	if cred.p == nil {
		return object{}, ErrNoKey
	}
	return cred, nil
}

func statusOf(res object) error {
	var status int32
	if err := res.call(slotStatus, uintptr(unsafe.Pointer(&status))); err != nil {
		return err
	}
	return keyStatus(status)
}

func withKeyManager(f func(object) error) error {
	return withStatics(keyManagerClass, &iidKeyManager, f)
}

// bufferStatics is CryptographicBuffer's static methods. Call it on the thread
// for it only.
func bufferStatics() (object, error) {
	name, err := hstring(cryptoBufferClass)
	if err != nil {
		return object{}, err
	}
	defer procWindowsDeleteString.Call(name)
	var statics object
	if r, _, _ := procRoGetActivationFactory.Call(name, uintptr(unsafe.Pointer(&iidCryptoBuffer)), uintptr(unsafe.Pointer(&statics))); int32(r) < 0 {
		return object{}, fmt.Errorf("%w (HRESULT 0x%08x)", ErrUnavailable, uint32(r))
	}
	return statics, nil
}

// newBuffer is b as an IBuffer.
func newBuffer(b []byte) (object, error) {
	statics, err := bufferStatics()
	if err != nil {
		return object{}, err
	}
	defer statics.release()
	var buf object
	err = statics.call(slotFromBytes, uintptr(len(b)), uintptr(unsafe.Pointer(unsafe.SliceData(b))), uintptr(unsafe.Pointer(&buf)))
	return buf, err
}

// bufferBytes is what an IBuffer holds.
func bufferBytes(buf object) ([]byte, error) {
	statics, err := bufferStatics()
	if err != nil {
		return nil, err
	}
	defer statics.release()
	var n uint32
	var p *byte
	if err := statics.call(slotToBytes, uintptr(buf.p), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&p))); err != nil {
		return nil, err
	}
	if p == nil {
		return nil, nil
	}
	defer windows.CoTaskMemFree(unsafe.Pointer(p))
	b := unsafe.Slice(p, n)
	defer clear(b)
	return bytes.Clone(b), nil
}

// bringForward returns what brings Windows Hello's prompt to the front, once:
// asked for by a program with no window of its own, it opens behind the rest.
func bringForward() func() {
	class, err := windows.UTF16PtrFromString("Credential Dialog Xaml Host")
	if err != nil {
		return nil
	}
	done := false
	return func() {
		if done {
			return
		}
		if hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(class)), 0); hwnd != 0 {
			r, _, _ := procSetForegroundWindow.Call(hwnd)
			done = r != 0
		}
	}
}
