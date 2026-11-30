package tray

import "github.com/ollykeran/sshush/internal/vaultops"

// What can be done with a key is in three places: the common things are
// buttons, and all of it is in the list's context menu, where the rest is in
// two submenus that the Share and More buttons drop too. What the menus say
// is worked out here, so it is tested on every OS.

// The buttons that drop the submenus.
const (
	idKeyShare = 1450 + iota
	idKeyMore
)

// Items of the Add button's menu, and the list's Export item. They are
// commands, not controls, so they sit apart from the window's item IDs.
const (
	idMenuAddFile = 900 + iota
	idMenuImportWindows
	idMenuImportPageant
	idMenuExportPPK
	idMenuNotify
	idMenuConfirm
)

// menuItem is an item of a popup menu: a command, a submenu when it has
// children, or a separator when it has no text.
type menuItem struct {
	id       uint16
	text     string
	off      bool // greyed
	checked  bool
	children []menuItem
}

// keyMenus is what the menus go by.
type keyMenus struct {
	state   MainState
	sel     *vaultops.IdentityView
	actions MainActions
	notify  bool // the key is marked to be notified of
	busy    bool
}

// share is what makes the key known elsewhere.
func (k keyMenus) share() []menuItem {
	off := !canGive(k.state, k.sel) || k.busy
	return []menuItem{
		{id: idMenuDeploy, text: "&Deploy to server…", off: off},
		{id: idMenuGitHub, text: "Add to &GitHub…", off: off},
		{id: idMenuGitLab, text: "Add to Git&Lab…", off: off},
		{},
		{id: idMenuSigning, text: "Use for git &signing…", off: off},
		{id: idMenuHosts, text: "&Hosts…", off: off},
		{id: idMenuSSHHost, text: "Add to ssh &config…", off: off},
	}
}

// more is what is seldom done.
func (k keyMenus) more() []menuItem {
	items := []menuItem{
		{id: idMainCopyFp, text: "Copy &fingerprint", off: !k.actions.Copy},
		{id: idMainAttachCert, text: "&Attach certificate…", off: !k.actions.AttachCert},
		{id: idMenuExportPPK, text: "&Export as PPK…", off: !k.actions.ExportPPK},
	}
	if k.state.showsVault() {
		work := keyWork(k.state, k.sel)
		items = append(items, menuItem{})
		if work.Finish {
			items = append(items, menuItem{id: idMenuRotateFinish, text: "&Remove the replaced key…", off: k.busy})
		} else {
			items = append(items, menuItem{id: idMenuRotate, text: "Replace with a &new key…", off: !work.Rotate || k.busy})
		}
	}
	return items
}

// context is the list's context menu.
func (k keyMenus) context() []menuItem {
	load := menuItem{id: idMainLoad, text: "&Load into the agent\tEnter", off: !k.actions.Load}
	switch {
	case k.actions.UnlockKey:
		load = menuItem{id: idMainLoad, text: "Un&lock with its passphrase…\tEnter"}
	case k.actions.Unload:
		load = menuItem{id: idMainLoad, text: "Un&load from the agent\tEnter"}
	}
	fp := ""
	if k.sel != nil {
		fp = k.sel.Fingerprint
	}
	items := []menuItem{
		{id: idMainCopyPub, text: "&Copy public key\tCtrl+C", off: !k.actions.Copy},
		load,
		{id: idMainRename, text: "Re&name…\tF2", off: !k.actions.Rename},
		{},
		{id: idMenuConfirm, text: "&Ask before each use", off: k.state.Policies == nil || fp == "" || k.busy, checked: k.state.Policies[fp].Confirm},
		{id: idMenuNotify, text: "Noti&fy when used", off: fp == "" || k.busy, checked: k.notify},
		{},
		{text: "&Share", off: !canGive(k.state, k.sel) || k.busy, children: k.share()},
		{text: "&More", children: k.more()},
	}
	if k.state.showsVault() {
		items = append(items, menuItem{}, menuItem{id: idMainRemove, text: "&Remove from the vault…\tDel", off: !k.actions.Remove})
	}
	return items
}
