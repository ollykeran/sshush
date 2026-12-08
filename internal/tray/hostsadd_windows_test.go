package tray

import (
	goruntime "runtime"
	"testing"
)

// openHostsAdd opens the Add host keys dialog on the tests' desktop, and
// returns it and what it ended with, once it has.
func openHostsAdd(t *testing.T) (*testDialog, func() int) {
	t.Helper()
	hostsAddDialog.host, hostsAddDialog.lines, hostsAddDialog.hostErr, hostsAddDialog.linesErr = "", "", "", ""
	hostsAddDialog.addr, hostsAddDialog.entries = "", nil
	ended := make(chan int, 1)
	u := onDesktop(t, func() {
		goruntime.LockOSThread()
		r, _ := runTemplate(0, hostsAddTemplate(), hostsAddDialogProc)
		ended <- r
	})
	return u.dialog(), func() int { u.wait(); return <-ended }
}

func TestHostsAddAsksAHost(t *testing.T) {
	d, result := openHostsAdd(t)
	if d.focus() != idAddHost || d.defaultID() != idAddAsk {
		t.Errorf("focus %d, default %d", d.focus(), d.defaultID())
	}
	if d.enabled(idAddAsk) || d.enabled(idAddLinesOK) {
		t.Error("a button is enabled with nothing to go on")
	}
	d.typeText(idAddHost, "bad/host")
	d.click(idAddAsk)
	if d.text(idAddHostError) == "" || d.text(idAddLinesError) != "" {
		t.Errorf("errors %q, %q", d.text(idAddHostError), d.text(idAddLinesError))
	}
	d.erase(idAddHost)
	if d.text(idAddHostError) != "" {
		t.Error("the error stays after the host was changed")
	}
	d.typeText(idAddHost, "server.example:2222")
	d.click(idAddAsk)
	if r := result(); r != idAddAsk || hostsAddDialog.addr != "server.example:2222" || hostsAddDialog.entries != nil {
		t.Errorf("%d, %q, %d", r, hostsAddDialog.addr, len(hostsAddDialog.entries))
	}
}

func TestHostsAddTakesLines(t *testing.T) {
	d, result := openHostsAdd(t)
	d.send(d.hwnd, wmNextDlgCtl, d.item(idAddLines), 1)
	if d.defaultID() != idAddLinesOK {
		t.Errorf("default %d in the lines", d.defaultID())
	}
	d.typeText(idAddLines, "junk")
	d.click(idAddLinesOK)
	if d.text(idAddLinesError) == "" {
		t.Error("no error for junk")
	}
	setText(d.item(idAddLines), "# a note\r\na.example "+authorized(hostKey(t))+"\r\n")
	d.click(idAddLinesOK)
	if r := result(); r != idAddLinesOK || len(hostsAddDialog.entries) != 1 || hostsAddDialog.addr != "" {
		t.Errorf("%d, %d, %q", r, len(hostsAddDialog.entries), hostsAddDialog.addr)
	}
}

// Asked again after a host could not be reached, the dialog keeps what was
// typed and says why beside the host.
func TestHostsAddShowsWhyAgain(t *testing.T) {
	stub(t, &osBeep, func() {})
	hostsAddDialog.host, hostsAddDialog.hostErr = "far.example", "Could not ask far.example for its keys: it did not answer."
	ended := make(chan int, 1)
	u := onDesktop(t, func() {
		goruntime.LockOSThread()
		r, _ := runTemplate(0, hostsAddTemplate(), hostsAddDialogProc)
		ended <- r
	})
	d := u.dialog()
	if d.text(idAddHost) != "far.example" || d.text(idAddHostError) == "" || d.focus() != idAddHost {
		t.Errorf("%q, %q, focus %d", d.text(idAddHost), d.text(idAddHostError), d.focus())
	}
	d.escape()
	u.wait()
	if r := <-ended; r != idCancel {
		t.Errorf("Esc ended it with %d", r)
	}
	hostsAddDialog.host, hostsAddDialog.hostErr = "", ""
}
