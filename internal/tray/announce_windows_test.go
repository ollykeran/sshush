package tray

import (
	"slices"
	"testing"
)

// announced records the controls screen readers are told of.
func announced(t *testing.T) *[]uintptr {
	t.Helper()
	got := &[]uintptr{}
	stub(t, &announce, func(hwnd uintptr) { *got = append(*got, hwnd) })
	return got
}

// An error stays through what comes by itself, and goes with the next thing
// the user does.
func TestErrorOutlivesRefreshes(t *testing.T) {
	const problem = "Could not open the log file."
	d, done := openTabs(t)
	d.click(idMainTabActivity)
	checkedTab(d)
	idle(d)
	fail := func() { onWindow(d, func() { activeMain.setStatus(problem, true) }) }
	fail()
	d.send(d.hwnd, wmMainActivity, 0, 0)
	if got := d.text(idMainStatus); got != problem || !activeMain.statusErr {
		t.Errorf("after an event: %q", got)
	}
	for range 2 { // kept once, it is still the action's
		refresh(d)
		if got := d.text(idMainStatus); got != problem || !activeMain.statusErr {
			t.Errorf("after a refresh: %q", got)
		}
	}
	d.typeText(idActFilter, "x")
	if got := d.text(idMainStatus); got == problem || activeMain.statusErr {
		t.Errorf("after filtering: %q", got)
	}
	fail()
	d.click(idMainTabKeys)
	checkedTab(d)
	if got := d.text(idMainStatus); got == problem || activeMain.actionErr {
		t.Errorf("after another tab: %q", got)
	}
	fail()
	onWindow(d, func() { activeMain.run("Asking the agent…", nil) })
	idle(d)
	if got := d.text(idMainStatus); got == problem || activeMain.actionErr {
		t.Errorf("after Refresh: %q", got)
	}
	done()
}

// A changed status is announced once, and one that counts events is not.
func TestStatusIsAnnounced(t *testing.T) {
	d, done := openTabs(t)
	d.click(idMainTabActivity)
	checkedTab(d)
	idle(d)
	got := announced(t)
	set := func() { onWindow(d, func() { activeMain.setStatus("Something new.", false) }) }
	set()
	set()
	if len(*got) != 1 || (*got)[0] != d.item(idMainStatus) {
		t.Errorf("announced %v", *got)
	}
	d.send(d.hwnd, wmMainActivity, 0, 0)
	if len(*got) != 1 || d.text(idMainStatus) == "Something new." {
		t.Errorf("after an event: announced %v, says %q", *got, d.text(idMainStatus))
	}
	done()
}

// What is wrong with a field is announced, without moving the focus.
func TestFieldErrorIsAnnounced(t *testing.T) {
	stub(t, &osMessageBox, func(uintptr, string, uint32) int { return idNo })
	d, _, done := openKeys(t)
	got := announced(t)
	has := func(id int) bool { return slices.Contains(*got, d.item(id)) }
	d.send(d.hwnd, wmNextDlgCtl, d.item(idKeyExpires), 1)
	d.typeText(idKeyExpires, "soon")
	*got = nil
	d.send(d.hwnd, wmNextDlgCtl, d.item(idKeyNotes), 1)
	if !has(idKeyError) || d.focus() != idKeyNotes {
		t.Errorf("key: announced %v, focus on %d", has(idKeyError), d.focus())
	}
	d.click(idMainTabSettings)
	checkedTab(d)
	onWindow(d, func() { activeMain.openSetting(idSetSocket) })
	*got = nil
	d.erase(idSetSocket)
	if !has(idSetSocketCaption) || has(idSetVaultCaption) || d.focus() != idSetSocket {
		t.Errorf("settings: announced %v, another %v, focus on %d", has(idSetSocketCaption), has(idSetVaultCaption), d.focus())
	}
	done()
}
