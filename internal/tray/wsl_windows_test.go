package tray

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/ollykeran/sshush/internal/doctor"
)

// wslIdle waits until the distros have answered.
func wslIdle(d *testDialog) {
	d.u.t.Helper()
	d.u.until("the distros have answered", func() bool {
		busy := true
		onWindow(d, func() { busy = activeMain.wsl.busy })
		return !busy
	})
}

// The WSL category asks the distros when it comes up, and again when told to,
// but no other does, and not twice at once.
func TestWSLAsks(t *testing.T) {
	d, done := openSettings(t, catGeneral)
	var asked atomic.Int32
	hold := make(chan struct{})
	stub(t, &osAskDistros, func(context.Context, doctor.System) []wslDistro {
		asked.Add(1)
		<-hold
		return []wslDistro{{doctor.Distro{Name: "Arch"}, false}, {doctor.Distro{Name: "Debian"}, true}}
	})
	if asked.Load() != 0 {
		t.Error("it asks before it is shown")
	}
	// As a click in the list does.
	onWindow(d, func() {
		activeMain.selectCategory(catWSL)
		activeMain.category = catGeneral
		activeMain.categoryChanged()
	})
	if d.enabled(idWSLAgain) || d.enabled(idWSLSetUp) || d.text(idWSLStatus) == "" {
		t.Errorf("being asked, it says %q", d.text(idWSLStatus))
	}
	onWindow(d, func() { activeMain.askWSL() })
	if !activeMain.state.Reachable && activeMain.busy {
		t.Error("the rest of the window waits for it")
	}
	close(hold)
	wslIdle(d)
	if n := asked.Load(); n != 1 || !d.enabled(idWSLAgain) || !d.enabled(idWSLSetUp) || d.enabled(idWSLRemove) {
		t.Errorf("asked %d times; detail %q", n, d.text(idWSLDetail))
	}

	// Asked again, it keeps the distro chosen, and the focus.
	d.send(d.item(idWSLList), lbSetCurSel, 1, 0)
	d.send(d.hwnd, wmNextDlgCtl, d.item(idWSLAgain), 1)
	d.click(idWSLAgain)
	wslIdle(d)
	if n := asked.Load(); n != 2 || listSelection(d.item(idWSLList)) != 1 || d.focus() != idWSLAgain {
		t.Errorf("asked %d times, row %d, focus on %d", n, listSelection(d.item(idWSLList)), d.focus())
	}

	// Coming back to the page with it chosen asks too.
	d.click(idMainTabKeys)
	checkedTab(d)
	if d.click(idMainTabSettings); checkedTab(d) != idMainTabSettings {
		t.Error("not on Settings")
	}
	wslIdle(d)
	if n := asked.Load(); n != 3 {
		t.Errorf("back on the page, asked %d times", n)
	}
	done()
}

func TestWSLWithNoDistros(t *testing.T) {
	d, done := openSettings(t, catWSL)
	onWindow(d, func() { activeMain.categoryShown() })
	wslIdle(d)
	if d.text(idWSLStatus) != "There are no WSL distros on this PC." || d.enabled(idWSLSetUp) {
		t.Errorf("says %q", d.text(idWSLStatus))
	}
	done()
}

// The window can be closed while the distros are being asked.
func TestWSLClosesWhileAsking(t *testing.T) {
	d, done := openSettings(t, catWSL)
	hold, over := make(chan struct{}), make(chan struct{})
	stub(t, &osAskDistros, func(context.Context, doctor.System) []wslDistro { <-hold; close(over); return nil })
	onWindow(d, func() { activeMain.askWSL() })
	done()
	close(hold)
	<-over
}
