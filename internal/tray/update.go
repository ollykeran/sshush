package tray

import (
	"strconv"
	"strings"
	"time"
)

// Once a day, where the user has turned that on, the tray asks GitHub whether
// there is a newer release. When it does and what it keeps is worked out here,
// so it is tested on every OS; update_windows.go asks.

const (
	updateEvery = 24 * time.Hour
	// releasePage is fixed: nothing an answer says is ever opened.
	releasePage = "https://github.com/ollykeran/sshush/releases/latest"
	wingetID    = "ollykeran.sshush"
)

// updateState is what is kept of the checks.
type updateState struct {
	Checked time.Time // the last one, whether or not it was answered
	Latest  string    // the release it found
	Said    string    // the release there has been a notification of
}

// due reports whether it is time to check at now. A clock that was set back
// does not put it off.
func (u updateState) due(now time.Time) bool {
	since := now.Sub(u.Checked)
	return since >= updateEvery || since < 0
}

func (u updateState) encode() []byte {
	return []byte(strconv.FormatInt(u.Checked.Unix(), 10) + "\n" + u.Latest + "\n" + u.Said)
}

// decodeUpdateState reads what encode wrote. Anything else is no check yet.
func decodeUpdateState(b []byte) updateState {
	parts := strings.Split(string(b), "\n")
	if len(parts) != 3 {
		return updateState{}
	}
	sec, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return updateState{}
	}
	return updateState{time.Unix(sec, 0), parts[1], parts[2]}
}

// installedByWinget reports whether the program at exe is one winget installed
// from a zip.
func installedByWinget(exe string) bool {
	return strings.Contains(strings.ToLower(strings.ReplaceAll(exe, "/", `\`)), `\winget\packages\`)
}
