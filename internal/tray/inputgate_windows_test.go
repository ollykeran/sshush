package tray

import (
	"os"
	goruntime "runtime"
	"testing"
	"time"
	"unsafe"

	"github.com/ollykeran/sshush/internal/agent"
)

// openApproval runs the real dialog, has act press things in it once it takes
// answers, and reports whether that allowed the request. act runs on another
// thread. What is not allowed within a second is denied.
func openApproval(t *testing.T, act func(hwnd, allow uintptr)) bool {
	t.Helper()
	req := agent.ApprovalRequest{ID: "a", KeyComment: "work"}
	state := agent.ApprovalState{Pending: []agent.ApprovalRequest{req}}
	tr := &tray{}
	tr.approvals.set(state)
	result := make(chan int, 1)
	go func() {
		goruntime.LockOSThread()
		defer goruntime.UnlockOSThread()
		result <- tr.runApproval(req, state)
	}()
	var hwnd uintptr
	for end := time.Now().Add(5 * time.Second); hwnd == 0; hwnd = approvalDialog.hwnd.Load() {
		if time.Now().After(end) {
			t.Fatal("the dialog did not open")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(approvalGuard + 100*time.Millisecond)
	act(hwnd, control(hwnd, idApproveOnce))
	select {
	case r := <-result:
		return r == idOK && approvalDialog.result.Allow
	case <-time.After(time.Second):
	}
	procPostMessageW.Call(hwnd, wmCommand, idCancel, 0)
	select {
	case <-result:
	case <-time.After(5 * time.Second):
		t.Fatal("the dialog did not close")
	}
	return false
}

// trust has only input of that origin taken for the user's.
func trust(t *testing.T, origin uint32) {
	stub(t, &osInputIsUsers, func(known bool, o uint32) bool { return known && o == origin })
}

// TestApprovalInput presses things in the dialog by message, with the source
// of posted messages, which have none, taken for the user's or not.
func TestApprovalInput(t *testing.T) {
	const inMiddle = 5 | 5<<16 // a position inside a button
	post := func(h uintptr, msg, w, l uintptr) { procPostMessageW.Call(h, msg, w, l) }
	click := func(d *testDialog) {
		b := d.item(idApproveOnce)
		post(b, msgLButtonDown, 1, inMiddle)
		post(b, msgLButtonUp, 0, inMiddle)
	}
	dragOff := func(d *testDialog) {
		b := d.item(idApproveOnce)
		post(b, msgLButtonDown, 1, inMiddle)
		post(b, msgLButtonUp, 0, 5|5000<<16)
	}
	enter := func(d *testDialog) {
		b := d.item(idApproveOnce)
		d.send(d.hwnd, wmNextDlgCtl, b, 1) // or Enter denies
		post(b, msgKeyDown, keyReturn, 0)
	}
	for name, c := range map[string]struct {
		users, front bool
		act          func(*testDialog)
		want         bool
	}{
		"click":               {true, true, click, true},
		"click, not front":    {true, false, click, false},
		"click, not users":    {false, true, click, false},
		"enter":               {true, true, enter, true},
		"enter, not front":    {true, false, enter, false},
		"enter, not users":    {false, true, enter, false},
		"let go of elsewhere": {true, true, dragOff, false},
		"posted BM_CLICK":     {true, true, func(d *testDialog) { d.post(idApproveOnce) }, false},
		"sent BM_CLICK":       {true, true, func(d *testDialog) { d.click(idApproveOnce) }, false},
		"posted WM_COMMAND":   {true, true, func(d *testDialog) { post(d.hwnd, wmCommand, idApproveOnce, d.item(idApproveOnce)) }, false},
		"sent WM_COMMAND":     {true, true, func(d *testDialog) { d.command(idApproveOnce) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			if c.users {
				trust(t, 0)
			}
			stub(t, &osForeground, func() uintptr {
				if c.front {
					return approvalDialog.hwnd.Load()
				}
				return 0
			})
			a := newApprovals(t)
			u, d := a.open(testRequest("r"))
			c.act(d)
			if c.want {
				d.gone()
			} else {
				d.stays()
				a.silent()
				d.click(idCancel)
			}
			if got := a.answer(); got.Allow != c.want {
				t.Errorf("sent %+v", got)
			}
			a.stop(u)
		})
	}
}

// TestApprovalDialogInjected injects keys and clicks, which needs the dialog on
// the desktop that is displayed. So it runs only when asked, with SSHUSH_TEST_INPUT=1, on a desktop left alone meanwhile. Windows
// marks them injected, so they are taken only when that is trusted: this is
// what shows that their source is still known when it is looked at.
func TestApprovalDialogInjected(t *testing.T) {
	if os.Getenv("SSHUSH_TEST_INPUT") == "" {
		t.Skip("set SSHUSH_TEST_INPUT=1 to inject keys and clicks")
	}
	keybd, mouse := user32.NewProc("keybd_event"), user32.NewProc("mouse_event")
	cursor, rect, at := user32.NewProc("GetCursorPos"), user32.NewProc("GetWindowRect"), user32.NewProc("WindowFromPoint")
	// onto puts the button under the pointer, rather than move the pointer.
	onto := func(hwnd, button uintptr) bool {
		var p struct{ x, y int32 }
		var d, b struct{ left, top, right, bottom int32 }
		cursor.Call(uintptr(unsafe.Pointer(&p)))
		rect.Call(hwnd, uintptr(unsafe.Pointer(&d)))
		rect.Call(button, uintptr(unsafe.Pointer(&b)))
		x, y := p.x-(b.left+b.right)/2+d.left, p.y-(b.top+b.bottom)/2+d.top
		procSetWindowPos.Call(hwnd, hwndTopmost, uintptr(x), uintptr(y), 0, 0, 1)
		time.Sleep(300 * time.Millisecond)
		h, _, _ := at.Call(uintptr(uint32(p.x)) | uintptr(uint32(p.y))<<32)
		return h == button
	}
	keys := func(codes ...uintptr) func(t *testing.T) func(hwnd, allow uintptr) {
		return func(t *testing.T) func(hwnd, allow uintptr) {
			return func(hwnd, allow uintptr) {
				procSendMessageW.Call(hwnd, wmNextDlgCtl, allow, 1)
				if osForeground() != hwnd {
					t.Error("the dialog is not in the foreground")
					return
				}
				for _, k := range codes {
					keybd.Call(k, 0, 0, 0)
				}
				for i := len(codes) - 1; i >= 0; i-- {
					keybd.Call(codes[i], 0, 2, 0)
				}
			}
		}
	}
	click := func(t *testing.T) func(hwnd, allow uintptr) {
		return func(hwnd, allow uintptr) {
			if !onto(hwnd, allow) {
				t.Error("the pointer is not over the button")
				return
			}
			mouse.Call(2, 0, 0, 0, 0)
			mouse.Call(4, 0, 0, 0, 0)
		}
	}
	for name, act := range map[string]func(*testing.T) func(hwnd, allow uintptr){
		"space": keys(keySpace), "enter": keys(keyReturn), "letter": keys('A'), "alt": keys(0x12, 'A'), "click": click,
	} {
		t.Run(name, func(t *testing.T) {
			if openApproval(t, act(t)) {
				t.Error("injected input was taken")
			}
			trust(t, 2) // IMO_INJECTED
			if !openApproval(t, act(t)) {
				t.Error("input whose source is trusted was not taken")
			}
		})
	}
}
