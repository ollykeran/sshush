package tray

import (
	"testing"

	"golang.org/x/sys/windows"
)

// refresh has the window look at the agent as the tray does when something
// changed, and waits until it has.
func refresh(d *testDialog) {
	d.u.t.Helper()
	d.send(d.hwnd, wmMainRefresh, 0, 0)
	d.u.until("it has asked the agent", func() bool {
		d.send(d.hwnd, wmNull, 0, 0)
		return !activeMain.probing && !activeMain.busy
	})
	d.stays()
}

// A refresh nobody asked for leaves what the user is typing, and where, alone.
func TestRefreshLeavesTypingAlone(t *testing.T) {
	stub(t, &osMessageBox, func(uintptr, string, uint32) int { return int(idNo) })
	d, done := openTabs(t)
	d.click(idMainTabSettings)
	checkedTab(d)
	onWindow(d, func() { activeMain.openSetting(idSetSocket) })
	d.typeText(idSetSocket, "x")
	want := d.text(idSetSocket)
	refresh(d)
	if d.focus() != idSetSocket {
		t.Errorf("the focus went to %d", d.focus())
	}
	if got := d.text(idSetSocket); got != want {
		t.Errorf("says %q, want %q", got, want)
	}
	done()
}

// What is asked for while the agent is being looked at runs after, and once.
func TestRunWaitsForTheRefresh(t *testing.T) {
	d, done := openTabs(t)
	ran := 0
	w := activeMain
	w.probing = true // a refresh that takes its time
	ask := func() { w.run("Working…", func() opResult { ran++; return opResult{status: "Did it."} }) }
	onWindow(d, ask)
	onWindow(d, ask) // busy: not a second time
	if ran != 0 || !w.busy {
		t.Errorf("ran %d times, busy %v", ran, w.busy)
	}
	w.start(nil, true)
	d.u.until("it has run", func() bool { d.send(d.hwnd, wmNull, 0, 0); return d.text(idMainStatus) == "Did it." })
	if ran != 1 || w.busy || w.probing || w.next != nil {
		t.Errorf("ran %d times, busy %v, probing %v", ran, w.busy, w.probing)
	}

	// Not on another agent than it was asked of.
	w.probing = true
	onWindow(d, ask)
	w.next.agent = "another"
	w.start(nil, true)
	d.u.until("it says so", func() bool { d.send(d.hwnd, wmNull, 0, 0); return d.text(idMainStatus) != "Working…" })
	if ran != 1 {
		t.Errorf("ran %d times", ran)
	}
	done()
}

const wmTestCall = wmApp + 0x200

// windowCall is what onWindow has the window's thread run.
var windowCall func()

// The main window's procedure, and a way in for tests.
func init() {
	mainDialogProc = windows.NewCallback(func(hwnd, msg, wParam, lParam uintptr) uintptr {
		if msg == wmTestCall {
			windowCall()
			return 1
		}
		return mainWindowProc(hwnd, msg, wParam, lParam)
	})
}

// onWindow runs f on the main window's own thread.
func onWindow(d *testDialog, f func()) {
	d.u.t.Helper()
	windowCall = f
	d.send(d.hwnd, wmTestCall, 0, 0)
}
