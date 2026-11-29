package tray

import (
	"fmt"
	goruntime "runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The harness opens the tray's real dialogs and works them by window message.
// They are on a desktop of the tests' own, which is never displayed, so a run
// neither shows anything nor takes the focus or the mouse. Dialogs keep their
// state in package variables, so no test that opens one may be parallel.

const (
	dialogTimeout = 5 * time.Second // for a dialog to come up, change or close
	sendTimeout   = 2000            // milliseconds, for one message
	genericAll    = 0x10000000
	smtoAbortHung = 0x2
	wmNull        = 0x0000
	wmClose       = 0x0010
	wmGetText     = 0x000D
	wmChar        = 0x0102
	bmClick       = 0x00F5
	dmGetDefID    = 0x0400
	gwlStyle      = ^uintptr(15) // -16
	gwlExStyle    = ^uintptr(19) // -20
	wsExTopmost   = 0x8
	classDialog   = "#32770"
)

var (
	testCreateDesktop      = user32.NewProc("CreateDesktopW")
	testSetThreadDesktop   = user32.NewProc("SetThreadDesktop")
	testEnumThreadWindows  = user32.NewProc("EnumThreadWindows")
	testIsWindow           = user32.NewProc("IsWindow")
	testIsWindowVisible    = user32.NewProc("IsWindowVisible")
	testSendMessageTimeout = user32.NewProc("SendMessageTimeoutW")
	testGetWindowLong      = user32.NewProc("GetWindowLongPtrW")
	testGetGUIThreadInfo   = user32.NewProc("GetGUIThreadInfo")
	testImmDisableIME      = windows.NewLazySystemDLL("imm32.dll").NewProc("ImmDisableIME")
)

// testDesktop is the tests' desktop. Where there can be none the tests fail
// rather than skip: a run that opened no dialog must not pass.
var testDesktop = sync.OnceValues(func() (uintptr, error) {
	name, err := windows.UTF16PtrFromString(fmt.Sprintf("sshush-test-%d", windows.GetCurrentProcessId()))
	if err != nil {
		return 0, err
	}
	h, _, e := testCreateDesktop.Call(uintptr(unsafe.Pointer(name)), 0, 0, 0, genericAll, 0)
	if h == 0 {
		return 0, fmt.Errorf("CreateDesktop: %w", e)
	}
	return h, nil
})

// foundDialogs is what enumDialogCallback collects. Windows callbacks are a
// limited resource, so there is one, made once.
var foundDialogs struct {
	sync.Mutex
	hwnds []uintptr
}

var enumDialogCallback = windows.NewCallback(func(hwnd, _ uintptr) uintptr {
	var buf [32]uint16
	n, _, _ := procGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if windows.UTF16ToString(buf[:n]) == classDialog {
		foundDialogs.hwnds = append(foundDialogs.hwnds, hwnd)
	}
	return 1
})

// uiThread is a thread on the tests' desktop, running something that opens
// dialogs.
type uiThread struct {
	t    *testing.T
	tid  uint32
	done chan struct{}
}

// onDesktop runs f on a thread of its own, on the tests' desktop. f has to
// return by the end of the test; a dialog still open then is closed, and the
// test fails.
func onDesktop(t *testing.T, f func()) *uiThread {
	t.Helper()
	desktop, err := testDesktop()
	if err != nil {
		t.Fatal(err)
	}
	u := &uiThread{t: t, done: make(chan struct{})}
	ready := make(chan error, 1)
	go func() {
		defer close(u.done)
		// Never unlocked, so that the thread ends with the goroutine.
		goruntime.LockOSThread()
		if r, _, e := testSetThreadDesktop.Call(desktop); r == 0 {
			ready <- fmt.Errorf("SetThreadDesktop: %w", e)
			return
		}
		u.tid = windows.GetCurrentThreadId()
		ready <- nil
		f()
	}()
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(u.cleanup)
	return u
}

func (u *uiThread) cleanup() {
	select {
	case <-u.done:
		return
	case <-time.After(100 * time.Millisecond):
	}
	u.t.Error("the test ended with its dialog open, or its thread running")
	deadline := time.Now().Add(dialogTimeout)
	for time.Now().Before(deadline) {
		for _, h := range u.dialogs() {
			// Both: the recovery phrase's has no Cancel.
			procPostMessageW.Call(h, wmCommand, idCancel, 0)
			procPostMessageW.Call(h, wmCommand, idOK, 0)
		}
		select {
		case <-u.done:
			return
		case <-time.After(20 * time.Millisecond):
		}
	}
	// What follows would share its package variables and locks.
	panic("tray test: a dialog could not be closed")
}

func (u *uiThread) dialogs() []uintptr {
	foundDialogs.Lock()
	defer foundDialogs.Unlock()
	foundDialogs.hwnds = nil
	testEnumThreadWindows.Call(uintptr(u.tid), enumDialogCallback, 0)
	return foundDialogs.hwnds
}

// dialog is the dialog now open, once it is ready. Windows shows a dialog only
// after it has handled WM_INITDIALOG.
func (u *uiThread) dialog() *testDialog {
	u.t.Helper()
	var d *testDialog
	u.until("a dialog comes up", func() bool {
		for _, h := range u.dialogs() {
			if r, _, _ := testIsWindowVisible.Call(h); r != 0 {
				d = &testDialog{u: u, hwnd: h}
				return true
			}
		}
		return false
	})
	d.send(d.hwnd, wmNull, 0, 0)
	return d
}

// wait has what onDesktop runs return.
func (u *uiThread) wait() {
	u.t.Helper()
	select {
	case <-u.done:
	case <-time.After(dialogTimeout):
		for _, h := range u.dialogs() {
			u.t.Logf("open: %s", (&testDialog{u: u, hwnd: h}).describe())
		}
		u.t.Fatal("what opened the dialog did not return")
	}
}

// until waits for ok.
func (u *uiThread) until(what string, ok func() bool) {
	u.t.Helper()
	for deadline := time.Now().Add(dialogTimeout); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			u.t.Fatalf("waited in vain until %s", what)
		}
	}
}

// testDialog is an open dialog.
type testDialog struct {
	u    *uiThread
	hwnd uintptr
}

// send has the dialog's thread handle a message, and returns its result.
func (d *testDialog) send(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	d.u.t.Helper()
	r, ok := sendTo(hwnd, msg, wParam, lParam)
	if !ok {
		d.u.t.Fatalf("the dialog did not answer message %#x", msg)
	}
	return r
}

func sendTo(hwnd uintptr, msg uint32, wParam, lParam uintptr) (result uintptr, ok bool) {
	r, _, _ := testSendMessageTimeout.Call(hwnd, uintptr(msg), wParam, lParam, smtoAbortHung, sendTimeout, uintptr(unsafe.Pointer(&result)))
	return result, r != 0
}

// item is the control id, which has to be there.
func (d *testDialog) item(id int) uintptr {
	d.u.t.Helper()
	h := control(d.hwnd, id)
	if h == 0 {
		d.u.t.Fatalf("there is no control %d", id)
	}
	return h
}

func (d *testDialog) has(id int) bool { return control(d.hwnd, id) != 0 }

// text is what the control id says.
func (d *testDialog) text(id int) string {
	d.u.t.Helper()
	s, ok := textOf(d.item(id))
	if !ok {
		d.u.t.Fatalf("control %d did not answer", id)
	}
	return s
}

func textOf(hwnd uintptr) (string, bool) {
	buf := make([]uint16, 4096)
	n, ok := sendTo(hwnd, wmGetText, uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])))
	if !ok {
		return "", false
	}
	return string(utf16.Decode(buf[:n])), true
}

// typeText types s into the control id, after what is there.
func (d *testDialog) typeText(id int, s string) {
	d.u.t.Helper()
	h := d.item(id)
	for _, c := range utf16.Encode([]rune(s)) {
		d.send(h, wmChar, uintptr(c), 0)
	}
}

// erase empties the edit control id as the user does.
func (d *testDialog) erase(id int) {
	d.u.t.Helper()
	d.send(d.item(id), emSetSel, 0, ^uintptr(0))
	d.send(d.item(id), wmChar, 8, 0) // backspace
}

// click clicks the button id and returns once the dialog has handled it.
func (d *testDialog) click(id int) {
	d.u.t.Helper()
	d.send(d.item(id), bmClick, 0, 0)
}

// post is click as another program may do it: it leaves the click in the queue.
func (d *testDialog) post(id int) {
	d.u.t.Helper()
	procPostMessageW.Call(d.item(id), bmClick, 0, 0)
}

// command is what the dialog manager makes of Enter (idOK) and Esc (idCancel).
func (d *testDialog) command(id int) {
	d.u.t.Helper()
	d.send(d.hwnd, wmCommand, uintptr(id), control(d.hwnd, id))
}

func (d *testDialog) escape() { d.u.t.Helper(); d.command(idCancel) }

// close is the title bar's close button, and Alt+F4. The dialog manager posts
// what it makes of it.
func (d *testDialog) close() { d.u.t.Helper(); d.send(d.hwnd, wmClose, 0, 0) }

// gone waits for the dialog to close.
func (d *testDialog) gone() {
	d.u.t.Helper()
	d.u.until("the dialog closes: "+d.describe(), func() bool { return !d.open() })
}

func (d *testDialog) open() bool {
	r, _, _ := testIsWindow.Call(d.hwnd)
	return r != 0
}

// stays checks that the dialog is open still, after what was posted to it.
func (d *testDialog) stays() {
	d.u.t.Helper()
	time.Sleep(50 * time.Millisecond)
	if !d.open() {
		d.u.t.Fatal("the dialog closed")
	}
	d.send(d.hwnd, wmNull, 0, 0)
}

func (d *testDialog) enabled(id int) bool {
	d.u.t.Helper()
	r, _, _ := procIsWindowEnabled.Call(d.item(id))
	return r != 0
}

func (d *testDialog) style(hwnd uintptr) uintptr {
	r, _, _ := testGetWindowLong.Call(hwnd, gwlStyle)
	return r
}

func (d *testDialog) exStyle(hwnd uintptr) uintptr {
	r, _, _ := testGetWindowLong.Call(hwnd, gwlExStyle)
	return r
}

// defaultID is the button Enter presses.
func (d *testDialog) defaultID() int {
	d.u.t.Helper()
	return int(d.send(d.hwnd, dmGetDefID, 0, 0) & 0xFFFF)
}

// focus is the control with the keyboard focus. Windows tells only a thread
// on the same desktop.
func (d *testDialog) focus() int {
	d.u.t.Helper()
	desktop, err := testDesktop()
	if err != nil {
		d.u.t.Fatal(err)
	}
	var info struct {
		size, flags                                    uint32
		active, focus, capture, menuOwner, move, caret uintptr
		caretRect                                      [4]int32
	}
	info.size = uint32(unsafe.Sizeof(info))
	got := make(chan uintptr)
	go func() {
		goruntime.LockOSThread() // never unlocked, as in onDesktop
		testSetThreadDesktop.Call(desktop)
		r, _, _ := testGetGUIThreadInfo.Call(uintptr(d.u.tid), uintptr(unsafe.Pointer(&info)))
		got <- r
	}()
	if <-got == 0 {
		d.u.t.Fatal("GetGUIThreadInfo failed")
	}
	id, _, _ := procGetDlgCtrlID.Call(info.focus)
	return int(id)
}

// describe is what the dialog shows, for a failure. It leaves out what is in
// a masked field.
func (d *testDialog) describe() string {
	var b strings.Builder
	title, _ := textOf(d.hwnd)
	fmt.Fprintf(&b, "%q", title)
	for _, id := range []int{idMessage, idError, idEdit, idOK, idCancel, idExtra} {
		h := control(d.hwnd, id)
		if h == 0 || id == idEdit && d.style(h)&esPassword != 0 {
			continue
		}
		if s, ok := textOf(h); ok && s != "" {
			fmt.Fprintf(&b, " %d=%q", id, s)
		}
	}
	return b.String()
}
