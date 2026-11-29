// Package winhello has Windows Hello make sure that the user is there, and
// Windows keep keys that only they, on this PC, can use.
package winhello

import (
	"errors"
	"fmt"
	goruntime "runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The Windows Runtime's UserConsentVerifier is called through its vtables, as
// the tray calls StartupTask: the order and IIDs are those of
// Windows.Security.Credentials.UI in the Windows SDK metadata.

var (
	combase                    = windows.NewLazySystemDLL("combase.dll")
	procRoInitialize           = combase.NewProc("RoInitialize")
	procRoGetActivationFactory = combase.NewProc("RoGetActivationFactory")
	procWindowsCreateString    = combase.NewProc("WindowsCreateString")
	procWindowsDeleteString    = combase.NewProc("WindowsDeleteString")

	iidStatics   = windows.GUID{Data1: 0xaf4f3f91, Data2: 0x564c, Data3: 0x4ddc, Data4: [8]byte{0xb8, 0xb5, 0x97, 0x34, 0x47, 0x62, 0x7c, 0x65}}
	iidAsyncInfo = windows.GUID{Data1: 0x00000036, Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
)

const (
	className = "Windows.Security.Credentials.UI.UserConsentVerifier"

	slotQueryInterface      = 0
	slotRelease             = 2
	slotCheckAvailability   = 6 // IUserConsentVerifierStatics
	slotRequestVerification = 7
	slotAsyncInfoStatus     = 7 // IAsyncInfo
	slotAsyncInfoCancel     = 9
	slotAsyncOpGetResults   = 8 // IAsyncOperation<T>

	asyncStarted   = 0
	asyncCompleted = 1

	// Timeout is how long the user has.
	timeout = 60 * time.Second
)

// ErrUnavailable reports that Windows Hello is not set up, or not now.
var ErrUnavailable = errors.New("Windows Hello is not available") //nolint:staticcheck // a name

// Available reports whether Windows Hello can be asked, or why not.
func Available() error {
	return withStatics(className, &iidStatics, func(statics object) error {
		var op object
		if err := statics.call(slotCheckAvailability, uintptr(unsafe.Pointer(&op))); err != nil {
			return err
		}
		defer op.release()
		result, err := await(op)
		if err == nil && result != 0 {
			err = fmt.Errorf("%w (%s)", ErrUnavailable, reason(result, "", "there is no device for it", "it is not set up", "it is turned off by policy", "the device is busy"))
		}
		return err
	})
}

// Verify has Windows Hello ask the user, showing message, and returns nil only
// when it made sure of them.
func Verify(message string) error {
	if err := Available(); err != nil {
		return err
	}
	return withStatics(className, &iidStatics, func(statics object) error {
		m, err := hstring(message)
		if err != nil {
			return err
		}
		defer procWindowsDeleteString.Call(m)
		var op object
		if err := statics.call(slotRequestVerification, m, uintptr(unsafe.Pointer(&op))); err != nil {
			return err
		}
		defer op.release()
		result, err := await(op)
		if err == nil && result != 0 {
			err = fmt.Errorf("Windows Hello: %s", reason(result, "", "there is no device for it", "it is not set up", "it is turned off by policy", "the device is busy", "too many attempts", "cancelled")) //nolint:staticcheck // a name
		}
		return err
	})
}

func reason(result int32, names ...string) string {
	if int(result) < len(names) && result >= 0 {
		return names[result]
	}
	return fmt.Sprint("result ", result)
}

// object is a COM interface pointer, and nothing else, so that &object can be
// given to a method to put one in.
type object struct{ p unsafe.Pointer }

func (o object) call(slot int, args ...uintptr) error {
	vtbl := *(**[16]uintptr)(o.p)
	r, _, _ := syscall.SyscallN(vtbl[slot], append([]uintptr{uintptr(o.p)}, args...)...)
	if int32(r) < 0 {
		return fmt.Errorf("Windows Hello: HRESULT 0x%08x", uint32(r)) //nolint:staticcheck // a name
	}
	return nil
}

func (o object) release() {
	if o.p != nil {
		_ = o.call(slotRelease)
	}
}

// calls carries work to the one thread that calls the Windows Runtime, which
// stays in its apartment for the life of the process.
var calls chan func()

func init() {
	calls = make(chan func())
}

var started = make(chan struct{}, 1)

func onThread(f func() error) error {
	select {
	case started <- struct{}{}:
		go func() {
			goruntime.LockOSThread()
			const multithreaded = 1
			procRoInitialize.Call(multithreaded)
			for call := range calls {
				call()
			}
		}()
	default: // started already
	}
	done := make(chan error, 1)
	calls <- func() { done <- f() }
	return <-done
}

// withStatics calls f with the interface iid of class's static methods, on the
// thread for it.
func withStatics(class string, iid *windows.GUID, f func(object) error) error {
	return onThread(func() error {
		name, err := hstring(class)
		if err != nil {
			return err
		}
		defer procWindowsDeleteString.Call(name)
		var statics object
		if r, _, _ := procRoGetActivationFactory.Call(name, uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&statics))); int32(r) < 0 {
			return fmt.Errorf("%w (HRESULT 0x%08x)", ErrUnavailable, uint32(r))
		}
		defer statics.release()
		return f(statics)
	})
}

// await waits for an IAsyncOperation of an enumeration and returns its result.
func await(op object) (int32, error) {
	result := int32(-1)
	if err := finish(op, nil); err != nil {
		return 0, err
	}
	err := op.call(slotAsyncOpGetResults, uintptr(unsafe.Pointer(&result)))
	return result, err
}

// awaitObject waits for an IAsyncOperation of an object and returns it, for
// the caller to release.
func awaitObject(op object, while func()) (object, error) {
	if err := finish(op, while); err != nil {
		return object{}, err
	}
	var result object
	if err := op.call(slotAsyncOpGetResults, uintptr(unsafe.Pointer(&result))); err != nil {
		return object{}, err
	}
	if result.p == nil {
		return object{}, errors.New("Windows Hello: no result") //nolint:staticcheck // a name
	}
	return result, nil
}

// finish waits for an asynchronous operation, calling while, if there is one,
// every now and then.
func finish(op object, while func()) error {
	var info object
	if err := op.call(slotQueryInterface, uintptr(unsafe.Pointer(&iidAsyncInfo)), uintptr(unsafe.Pointer(&info))); err != nil {
		return err
	}
	defer info.release()
	deadline := time.Now().Add(timeout)
	for {
		var status int32
		if err := info.call(slotAsyncInfoStatus, uintptr(unsafe.Pointer(&status))); err != nil {
			return err
		}
		switch status {
		case asyncCompleted:
			return nil
		case asyncStarted:
			if time.Now().After(deadline) {
				_ = info.call(slotAsyncInfoCancel)
				return errors.New("Windows Hello: no answer in time") //nolint:staticcheck // a name
			}
			if while != nil {
				while()
			}
			time.Sleep(20 * time.Millisecond)
		default:
			return errors.New("Windows Hello: the request failed") //nolint:staticcheck // a name
		}
	}
}

func hstring(s string) (uintptr, error) {
	u, err := windows.UTF16FromString(s)
	if err != nil {
		return 0, err
	}
	var h uintptr
	if r, _, _ := procWindowsCreateString.Call(uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&h))); int32(r) < 0 {
		return 0, fmt.Errorf("WindowsCreateString: HRESULT 0x%08x", uint32(r))
	}
	return h, nil
}
