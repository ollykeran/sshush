package tray

import (
	"context"
	"os"
	"time"

	"github.com/ollykeran/sshush/internal/platform"
	"github.com/ollykeran/sshush/internal/version"
	"golang.org/x/sys/windows"
)

// updateValue is the registry value updateState is kept in.
const updateValue = "UpdateCheck"

// canCheckUpdates reports whether there is a check to make: the Store updates
// its own installs, and a development build is no release.
func canCheckUpdates() bool { return !packaged() && version.Version != "dev" }

// updateChanged has the update check look at the settings again.
func (t *tray) updateChanged() {
	select {
	case t.updates <- struct{}{}:
	default: // it will
	}
}

// watchUpdates checks for a newer release once a day, while that is turned on,
// for as long as the tray runs.
func (t *tray) watchUpdates() {
	if !canCheckUpdates() {
		return
	}
	tick := time.NewTicker(10 * time.Minute)
	for {
		select {
		case <-t.updates:
		case <-tick.C:
		}
		latest := ""
		if t.trayConfig().CheckUpdates {
			latest = checkUpdate()
		}
		if old := t.update.Swap(&latest); old == nil || *old != latest {
			t.redrawMenu()
		}
	}
}

// checkUpdate is the newer release there is, or "", asking GitHub if it is time
// to. It says so the first time.
func checkUpdate() string {
	u := decodeUpdateState(loadSetting(updateValue))
	if u.due(time.Now()) {
		u.Checked = time.Now()
		if v, err := version.Latest(context.Background()); err == nil {
			u.Latest = v
		}
		saveSetting(updateValue, u.encode())
	}
	if u.Latest == "" || !version.Newer(u.Latest) {
		return ""
	}
	if u.Said != u.Latest {
		u.Said = u.Latest
		saveSetting(updateValue, u.encode())
		showToast("sshush " + u.Latest + " is available. Right-click the icon to get it.")
	}
	return u.Latest
}

// newRelease is the newer release there is, or "".
func (t *tray) newRelease() string {
	if v := t.update.Load(); v != nil {
		return *v
	}
	return ""
}

// getUpdate has winget update sshush if winget installed it, or opens the
// release's page.
func (t *tray) getUpdate() {
	var err error
	if exe, exeErr := os.Executable(); exeErr == nil && installedByWinget(exe) {
		err = platform.OpenConsole(false, "winget", "upgrade", wingetID)
	} else {
		err = openPage(releasePage)
	}
	if err != nil {
		showError("Could not open the update: " + oneLine(err.Error()))
	}
}

// openPage opens a page in the user's browser.
func openPage(url string) error {
	verb, _ := windows.UTF16PtrFromString("open")
	page, err := windows.UTF16PtrFromString(url)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, page, nil, nil, windows.SW_SHOWNORMAL)
}
