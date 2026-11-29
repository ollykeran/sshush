package tray

import (
	"strings"

	"github.com/ollykeran/sshush/internal/config"
)

// The More settings window has the tray's own settings that are kept in the
// config, as [tray]. What it offers and allows is worked out here, so it is
// tested on every OS; appsettings_windows.go draws it.

// More settings window item IDs.
const (
	idAppLockLabel = 840 + iota
	idAppLock
	idAppUnlockLabel
	idAppUnlock
	idAppTerminalLabel
	idAppTerminal
	idAppCommandLabel
	idAppCommand
	idAppPuTTY
	idAppUpdates
	idAppFlash
)

// appSettingsTemplate lays out the More settings window.
func appSettingsTemplate() []uint16 {
	const stop = wsChild | wsVisible | wsTabStop
	label := func(id uint16, y int16, text string) dlgItem {
		return dlgItem{style: wsChild | wsVisible, x: 10, y: y + 2, cx: 96, cy: 10, id: id, class: classStatic, text: text}
	}
	combo := func(id uint16, y int16) dlgItem {
		return dlgItem{style: stop | wsVScroll | cbsDropDownList, x: 110, y: y, cx: 170, cy: 100, id: id, class: classComboBox}
	}
	check := func(id uint16, y int16, text string) dlgItem {
		return dlgItem{style: stop | bsAutoCheckbox, x: 10, y: y, cx: 270, cy: 12, id: id, class: classButton, text: text}
	}
	items := []dlgItem{
		label(idAppLockLabel, 10, "Hotkey to &lock:"), combo(idAppLock, 10),
		label(idAppUnlockLabel, 28, "Hotkey to &unlock:"), combo(idAppUnlock, 28),
		label(idAppTerminalLabel, 46, "Connect o&pens:"), combo(idAppTerminal, 46),
		label(idAppCommandLabel, 64, "&Command (%h is the host):"),
		{style: stop | esAutoHScroll, exStyle: wsExClientEdge, x: 110, y: 64, cx: 170, cy: 14, id: idAppCommand, class: classEdit},
		check(idAppPuTTY, 84, "List PuTT&Y's saved sessions under Connect"),
		check(idAppUpdates, 100, "Check for &new versions once a day (asks github.com)"),
		check(idAppFlash, 116, "&Flash the icon when a key is used"),
		{style: wsChild | wsVisible | ssNoPrefix, x: 10, y: 132, cx: 270, cy: 18, id: idError, class: classStatic},
		{style: stop | bsDefPush, x: 176, y: 154, cx: 50, cy: 14, id: idOK, class: classButton, text: "Save"},
		{style: stop, x: 230, y: 154, cx: 50, cy: 14, id: idCancel, class: classButton, text: "Cancel"},
	}
	style := uint32(wsPopup | wsCaption | wsSysMenu | dsSetFont | dsModalFrame | dsSetForeground | dsCenter)
	return buildTemplate(style, 290, 176, "More settings", "Segoe UI", 9, items)
}

// terminalChoices are what Connect can open; the last is a command.
var terminalChoices = []struct{ value, label string }{
	{"", "Windows Terminal, if installed"},
	{config.TerminalWT, "Windows Terminal"},
	{config.TerminalConhost, "A console window"},
	{config.TerminalCustom, "A command"},
}

// terminalChoice is the choice that terminal, a [tray].terminal, is, and its
// command.
func terminalChoice(terminal string) (index int, command string) {
	if command, ok := strings.CutPrefix(terminal, config.TerminalCustom); ok {
		return len(terminalChoices) - 1, command
	}
	for i, c := range terminalChoices {
		if c.value == terminal {
			return i, ""
		}
	}
	return 0, ""
}

// appForm is what the window says.
type appForm struct {
	lock, unlock          string
	terminal              int
	command               string
	putty, updates, flash bool
}

// settings is f as [tray], or why it cannot be.
func (f appForm) settings() (c config.TrayConfig, problem string) {
	c = config.TrayConfig{HotkeyLock: f.lock, HotkeyUnlock: f.unlock, PuTTY: f.putty, CheckUpdates: f.updates, FlashOnUse: f.flash}
	if f.terminal > 0 && f.terminal < len(terminalChoices) {
		c.Terminal = terminalChoices[f.terminal].value
	}
	if c.Terminal == config.TerminalCustom {
		c.Terminal += strings.TrimSpace(f.command)
	}
	if err := config.CheckTerminal(c.Terminal); err != nil {
		return c, upperFirstRune(err.Error()) + "."
	}
	if f.lock != "" && f.lock == f.unlock {
		return c, "The two hotkeys cannot be the same."
	}
	return c, ""
}
