package tray

import (
	"strings"

	"github.com/ollykeran/sshush/internal/doctor"
)

// The WSL window lists the distros and how each reaches the agent, and sets
// them up. What it says is worked out here, so it is tested on every OS;
// wsl_windows.go draws it and does the work.

// WSL window item IDs.
const (
	idWSLList = 800 + iota
	idWSLDetail
	idWSLSetUp
	idWSLRemove
	idWSLAgain
)

// wslTemplate lays out the WSL window.
func wslTemplate() []uint16 {
	const stop = wsChild | wsVisible | wsTabStop
	items := []dlgItem{
		{style: stop | wsVScroll | wsBorder | lbsNotify | lbsNoIntegral, x: 10, y: 10, cx: 120, cy: 110, id: idWSLList, class: classListBox},
		{style: stop | esReadOnly | esMultiline | esAutoVScroll | wsVScroll, exStyle: wsExClientEdge, x: 138, y: 10, cx: 232, cy: 110, id: idWSLDetail, class: classEdit},
		{style: wsChild | wsVisible | ssNoPrefix | ssEndEllipsis, x: 10, y: 126, cx: 360, cy: 10, id: idMessage, class: classStatic},
		{style: stop, x: 10, y: 142, cx: 80, cy: 15, id: idWSLAgain, class: classButton, text: "&Ask again"},
		{style: stop, x: 122, y: 142, cx: 80, cy: 15, id: idWSLSetUp, class: classButton, text: "&Set up…"},
		{style: stop, x: 206, y: 142, cx: 80, cy: 15, id: idWSLRemove, class: classButton, text: "&Remove…"},
		{style: stop | bsDefPush, x: 290, y: 142, cx: 80, cy: 15, id: idCancel, class: classButton, text: "Close"},
	}
	style := uint32(wsPopup | wsCaption | wsSysMenu | dsSetFont | dsModalFrame | dsSetForeground | dsCenter)
	return buildTemplate(style, 380, 166, "sshush in WSL", "Segoe UI", 9, items)
}

// wslDistro is a distro in the list. One that does not run is not asked until
// the user sets it up, as asking starts it.
type wslDistro struct {
	doctor.Distro
	asked bool
}

// rows is the list's text.
func wslRows(ds []wslDistro) []string {
	var rows []string
	for _, d := range ds {
		mark := "–"
		switch {
		case d.asked && d.Err != nil:
			mark = "!"
		case d.asked && d.Ready():
			mark = "✓"
		}
		rows = append(rows, mark+"  "+d.Name)
	}
	return rows
}

// wslDetail is what the window says of one distro.
func wslDetail(d wslDistro) string {
	if !d.asked {
		return d.Name + "\r\n\r\nIt is not running. Set up starts it, and looks first at what is there."
	}
	text := d.Name + "\r\n\r\n" + upperFirstRune(strings.Join(strings.Fields(d.State()), " ")) + "."
	if v := d.InstalledVersion(); v != "" {
		text += "\r\n\r\nVersion: " + v
	}
	if d.Transport != "" {
		text += "\r\nTransport: " + d.Transport
	}
	return text
}

// wslCanSetUp and wslCanRemove are what the buttons are there for. A distro
// that was not asked may turn out to need neither.
func wslCanSetUp(d wslDistro) bool  { return !d.asked || d.CanSetUp() }
func wslCanRemove(d wslDistro) bool { return d.asked && d.Err == nil && d.Relay != "" }

// maxDiffLines is how much of a diff a message box shows.
const maxDiffLines = 24

// wslQuestion is what the user is asked before a distro is changed.
func wslQuestion(what, rc, diff string) string {
	text := what
	if diff != "" {
		ls := strings.Split(strings.TrimRight(diff, "\n"), "\n")
		if len(ls) > maxDiffLines {
			ls = append(ls[:maxDiffLines], "…")
		}
		text += "\n\n" + rc + " changes:\n\n" + strings.Join(ls, "\n")
	}
	return text + "\n\nGo on?"
}
