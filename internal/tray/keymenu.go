package tray

import "github.com/ollykeran/sshush/internal/vaultops"

// What is done with a key has one place: the common things are buttons, what
// is kept of it is in Details, what it is in Key data. The rest is in one menu,
// which the More button drops and a right-click opens. What it says is worked
// out here, so it is tested on every OS.

// idKeyMore is the button that drops the menu.
const idKeyMore = 1450

// Items of the Add button's menu, and the list's Export item. They are
// commands, not controls, so they sit apart from the window's item IDs.
const (
	idMenuAddFile = 900 + iota
	idMenuImportWindows
	idMenuImportPageant
	idMenuExportPPK
)

// menuItem is an item of a popup menu: a command, or a separator when it has
// no text.
type menuItem struct {
	id   uint16
	text string
	off  bool // greyed
}

// keyMenu is what can be done with the key sel that has no control of its own.
func keyMenu(s MainState, sel *vaultops.IdentityView, a MainActions, busy bool) []menuItem {
	off := !canGive(s, sel) || busy
	items := []menuItem{
		{id: idMenuDeploy, text: "&Deploy to server…", off: off},
		{id: idMenuGitHub, text: "Add to &GitHub…", off: off},
		{id: idMenuGitLab, text: "Add to Git&Lab…", off: off},
		{},
		{id: idMenuSigning, text: "Use for git &signing…", off: off},
		{id: idMenuHosts, text: "&Hosts…", off: off},
		{id: idMenuSSHHost, text: "Add to ssh &config…", off: off},
		{},
	}
	if s.showsVault() {
		work := keyWork(s, sel)
		if work.Finish {
			items = append(items, menuItem{id: idMenuRotateFinish, text: "&Remove the replaced key…", off: busy})
		} else {
			items = append(items, menuItem{id: idMenuRotate, text: "Replace with a &new key…", off: !work.Rotate || busy})
		}
	}
	return append(items, menuItem{id: idMenuExportPPK, text: "&Export as PPK…", off: !a.ExportPPK})
}
