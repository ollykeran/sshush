package tray

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/vaultops"
)

const bmGetCheckMsg = 0x00F0

var tabIDs = []int{idMainTabKeys, idMainTabVault, idMainTabActivity, idMainTabHosts, idMainTabSettings}

// openTabs opens the main window, for an agent that is not there.
func openTabs(t *testing.T) (*testDialog, func()) {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"USERPROFILE", "HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR"} {
		t.Setenv(name, dir)
	}
	t.Setenv("SSHUSH_CONFIG", filepath.Join(dir, "config.toml"))
	saveSetting(wizardValue, []byte{1}) // not due
	saveSetting(pageValue, []byte{pageKeys})
	stub(t, &osHelloAvailable, func() error { return nil })
	tr := &tray{env: vaultops.Env{SocketPath: testSocket}, kick: make(chan struct{}, 1), recheck: make(chan struct{}, 1), redraw: make(chan struct{}, 1),
		approvalKick: make(chan struct{}, 1)}
	u := onDesktop(t, func() { _ = showMainWindow(tr) })
	d := u.dialog()
	u.until("it has asked the agent", func() bool {
		d.send(d.hwnd, wmNull, 0, 0)
		return d.text(idMainAgent) != "" && d.enabled(idMainRefresh)
	})
	return d, func() { d.close(); u.wait() }
}

// checkedTab is the tab a screen reader says is chosen; there must be one.
func checkedTab(d *testDialog) int {
	d.u.t.Helper()
	// Clicks are followed by a message of the window's own; be after that.
	d.send(d.hwnd, wmNull, 0, 0)
	time.Sleep(50 * time.Millisecond)
	d.send(d.hwnd, wmNull, 0, 0)
	got := 0
	for _, id := range tabIDs {
		if d.send(d.item(id), bmGetCheckMsg, 0, 0) == 1 {
			if got != 0 {
				d.u.t.Errorf("both %d and %d are checked", got, id)
			}
			got = id
		}
	}
	return got
}

func TestTabsSayWhichIsChosen(t *testing.T) {
	d, done := openTabs(t)
	if got := checkedTab(d); got != idMainTabKeys {
		t.Errorf("at first %d", got)
	}
	for _, id := range tabIDs {
		d.click(id)
		if got := checkedTab(d); got != id || tabPage(uint16(id)) != activeMain.page {
			t.Errorf("after %d: %d, page %d", id, got, activeMain.page)
		}
	}
	done()
}

func TestTabsTakeArrowKeys(t *testing.T) {
	d, done := openTabs(t)
	d.send(d.hwnd, wmNextDlgCtl, d.item(idMainTabKeys), 1)
	procPostMessageW.Call(d.item(idMainTabKeys), 0x0100, 0x27, 1) // right
	if got := checkedTab(d); got != idMainTabVault {
		t.Errorf("after an arrow key: %d", got)
	}
	if d.focus() != idMainTabVault {
		t.Errorf("focus on %d", d.focus())
	}
	done()
}

// A page with changes asks once, and stays where the answer is to stay.
func TestTabsStayWithUnsavedSettings(t *testing.T) {
	asked, answer := 0, idCancel
	stub(t, &osMessageBox, func(uintptr, string, uint32) int { asked++; return answer })
	d, done := openTabs(t)
	d.click(idMainTabSettings)
	if got := checkedTab(d); got != idMainTabSettings {
		t.Errorf("the Settings tab is not chosen but %d", got)
	}
	d.send(d.hwnd, wmNextDlgCtl, d.item(idMainTabSettings), 1)
	d.click(idSetCards)
	if !activeMain.settings.dirty() {
		t.Error("nothing has changed")
	}
	d.send(d.hwnd, wmNextDlgCtl, d.item(idMainTabSettings), 1)
	procPostMessageW.Call(d.item(idMainTabSettings), 0x0100, 0x25, 1) // left
	d.u.until("it asks", func() bool { d.send(d.hwnd, wmNull, 0, 0); return asked > 0 })
	d.stays()
	if asked != 1 || checkedTab(d) != idMainTabSettings || activeMain.page != pageSettings || d.focus() != idMainTabSettings {
		t.Errorf("asked %d times, tab %d, page %d, focus on %d", asked, checkedTab(d), activeMain.page, d.focus())
	}
	answer = int(idNo)
	d.click(idMainTabKeys)
	if tab := checkedTab(d); asked != 2 || tab != idMainTabKeys {
		t.Errorf("asked %d times, tab %d", asked, checkedTab(d))
	}
	done()
}

func TestAccNames(t *testing.T) {
	_, done := openTabs(t)
	if n := len(activeMain.names.named); n != 2 {
		t.Errorf("%d controls were named", n)
	}
	done()
}

// A page does not say what the one before it did.
func TestTabsChangeTheStatus(t *testing.T) {
	d, done := openTabs(t)
	d.click(idMainTabHosts)
	checkedTab(d)
	if got := d.text(idMainStatus); !strings.Contains(got, "known_hosts") {
		t.Errorf("Known hosts says %q", got)
	}
	d.click(idMainTabKeys)
	checkedTab(d)
	if got := d.text(idMainStatus); strings.Contains(got, "known_hosts") {
		t.Errorf("Keys says %q", got)
	}
	done()
}

func TestVaultLeadsToApproval(t *testing.T) {
	d, done := openTabs(t)
	d.click(idMainTabVault)
	checkedTab(d)
	if got := d.text(idVaultAskCaption); got != approvalCaption("") {
		t.Errorf("says %q", got)
	}
	d.click(idVaultAsk)
	if got := checkedTab(d); got != idMainTabActivity || d.focus() != idActAsk {
		t.Errorf("tab %d, focus on %d", got, d.focus())
	}
	done()
}
