package tray

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/runtime"
)

// openSettings opens the Settings page at category cat.
func openSettings(t *testing.T, cat int) (*testDialog, func()) {
	t.Helper()
	d, done := openTabs(t)
	d.click(idMainTabSettings)
	checkedTab(d)
	onWindow(d, func() { activeMain.selectCategory(cat); activeMain.updateButtons() })
	return d, done
}

// choosePick chooses a drop-down's i-th, as the user does.
func choosePick(d *testDialog, id, i int) {
	d.u.t.Helper()
	d.send(d.item(id), cbSetCurSel, uintptr(i), 0)
	d.send(d.hwnd, wmCommand, uintptr(id)|cbnSelChange<<16, d.item(id))
}

func visible(d *testDialog, id int) bool {
	r, _, _ := testIsWindowVisible.Call(d.item(id))
	return r != 0
}

// A category shows its own rows, and the list says which is chosen.
func TestCategoriesShowTheirRows(t *testing.T) {
	d, done := openSettings(t, catGeneral)
	for i := range categories {
		onWindow(d, func() { activeMain.selectCategory(i); activeMain.updateButtons() })
		for j := range categories {
			for _, id := range categoryControls(j) {
				if id == idSetSave || id == idSetDiscard {
					continue
				}
				if visible(d, int(id)) != (i == j) {
					t.Errorf("in %s, %d of %s is shown: %v", categories[i].name, id, categories[j].name, i != j)
				}
			}
		}
		if visible(d, idSetSave) != categories[i].saves {
			t.Errorf("%s shows Save: %v", categories[i].name, !categories[i].saves)
		}
	}
	done()
}

// What acts at once leaves a draft of the rest alone, and is not undone by it.
func TestAtOnceAndDraftKeepApart(t *testing.T) {
	stub(t, &osMessageBox, func(uintptr, string, uint32) int { return idNo })
	d, done := openSettings(t, catAgent)
	d.click(idSetCards)
	if !activeMain.settings.dirty() || activeMain.catLabels[catAgent] != "Agent (not saved)" {
		t.Errorf("nothing has changed; it says %q", activeMain.catLabels[catAgent])
	}
	onWindow(d, func() { activeMain.openSetting(idAskMode) })
	if d.focus() != idAskMode {
		t.Errorf("focus on %d", d.focus())
	}
	choosePick(d, idAskMode, 2)
	onWindow(d, func() { activeMain.openSetting(idAppPuTTY) })
	d.click(idAppPuTTY)
	s, err := config.ReadCoreSettings(runtime.ConfigPathDefault())
	app, err2 := config.ReadTray(runtime.ConfigPathDefault())
	if err != nil || err2 != nil || s.ApprovalMode != approvalModes[2].mode || s.Cards || !app.PuTTY {
		t.Errorf("at once: %+v, %+v, %v, %v", s, app, err, err2)
	}
	if !activeMain.settings.dirty() || !activeMain.settings.edit.Cards {
		t.Error("the draft is gone")
	}
	onWindow(d, func() { activeMain.openSetting(idSetCards) })
	d.click(idSetSave)
	idle(d)
	s, err = config.ReadCoreSettings(runtime.ConfigPathDefault())
	app, err2 = config.ReadTray(runtime.ConfigPathDefault())
	if err != nil || err2 != nil || s.ApprovalMode != approvalModes[2].mode || !s.Cards || !app.PuTTY {
		t.Errorf("saved: %+v, %+v, %v, %v", s, app, err, err2)
	}
	done()
}

// A command that cannot be saved is said by the field, and asks before the
// page is left.
func TestCommandIsChecked(t *testing.T) {
	asked, answer := 0, idNo
	stub(t, &osMessageBox, func(uintptr, string, uint32) int { asked++; return answer })
	d, done := openSettings(t, catConnect)
	choosePick(d, idAppTerminal, len(terminalChoices)-1)
	d.send(d.hwnd, wmNextDlgCtl, d.item(idAppCommand), 1)
	d.erase(idAppCommand)
	d.typeText(idAppCommand, "no host")
	d.click(idMainTabVault)
	if got := checkedTab(d); got != idMainTabSettings || asked != 1 || d.focus() != idAppCommand {
		t.Errorf("asked %d times, tab %d, focus on %d", asked, got, d.focus())
	}
	if got := d.text(idAppCommandCaption); got == atOnceCaptions[idAppCommandCaption] {
		t.Errorf("the caption says %q", got)
	}
	answer = idYes
	d.click(idMainTabVault)
	if got := checkedTab(d); got != idMainTabVault || asked != 2 {
		t.Errorf("asked %d times, tab %d", asked, got)
	}
	done()
}

// The line for Git Bash can be copied whole.
func TestCopyCygwinLine(t *testing.T) {
	copied := ""
	stub(t, &osCopy, func(s string) error { copied = s; return nil })
	stub(t, &osMessageBox, func(uintptr, string, uint32) int { return idNo })
	d, done := openSettings(t, catAgent)
	if !activeMain.settings.edit.CygwinSocket {
		d.click(idSetCygwin)
	}
	d.click(idCygwinCopy)
	if want := cygwinLine(activeMain.settings.edit); copied != want {
		t.Errorf("copied %q, want %q", copied, want)
	}
	done()
}

// The notification settings are saved as they are ticked.
func TestNotifySettings(t *testing.T) {
	t.Cleanup(func() { saveSetting(notifyPolicyValue, nil) })
	d, done := openSettings(t, catNotify)
	if d.enabled(idNoteMarked) {
		t.Error("it can be narrowed while it is off")
	}
	d.click(idNoteOn)
	d.click(idNoteMarked)
	if p := activeMain.t.notifyPolicy(); !p.On || !p.MarkedOnly || p.CertExpiry {
		t.Errorf("%+v", p)
	}
	done()
}

// Remembered approvals are listed, and Cancel, the default, revokes none.
func TestAskRevoke(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		got := !revoke
		u := onDesktop(t, func() {
			var err error
			if got, err = askRevoke(0, grantLines([]agent.Grant{{KeyComment: "github", AllApps: true}})); err != nil {
				t.Error(err)
			}
		})
		d := u.dialog()
		if d.defaultID() != idCancel || d.focus() != idCancel {
			t.Errorf("Enter presses %d; focus on %d", d.defaultID(), d.focus())
		}
		if revoke {
			d.click(idOK)
		} else {
			d.escape()
		}
		u.wait()
		if got != revoke {
			t.Errorf("revoked: %v", got)
		}
	}
}

// A config that cannot be read leaves nothing to press.
func TestSettingsOfABadConfig(t *testing.T) {
	d, done := openSettings(t, catShortcuts)
	path := runtime.ConfigPathDefault()
	if filepath.Dir(path) != os.Getenv("USERPROFILE") {
		t.Fatalf("not the test's config: %s", path)
	}
	if err := os.WriteFile(path, []byte("[tray"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.click(idMainTabKeys)
	checkedTab(d)
	d.click(idMainTabSettings)
	checkedTab(d)
	if d.enabled(idAppLock) || d.enabled(idSetSocket) || !activeMain.statusErr {
		t.Errorf("says %q", d.text(idMainStatus))
	}
	done()
}
