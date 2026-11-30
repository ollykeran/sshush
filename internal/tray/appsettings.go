package tray

import (
	"strings"

	"github.com/ollykeran/sshush/internal/config"
)

// The Settings page has the tray's own settings that are kept in the config,
// as [tray], in two of its categories. What it offers and allows is worked out
// here, so it is tested on every OS; settingsnow_windows.go applies it.

// The [tray] settings' item IDs.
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

// appForm is what the page says.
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
