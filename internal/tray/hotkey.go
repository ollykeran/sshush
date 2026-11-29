package tray

import (
	"slices"
	"strconv"
	"strings"

	"github.com/ollykeran/sshush/internal/config"
)

// The hotkeys lock or unlock the agent whichever program is in front. What they
// are is worked out here, so it is tested on every OS; hotkey_windows.go has
// Windows tell of them.

// Modifiers as RegisterHotKey takes them.
const (
	modAlt   = 0x1
	modCtrl  = 0x2
	modShift = 0x4
	modWin   = 0x8
)

var hotkeyModBits = map[string]uint32{"alt": modAlt, "ctrl": modCtrl, "shift": modShift, "win": modWin}

// hotkeyCode is hotkey as RegisterHotKey takes it.
func hotkeyCode(hotkey string) (mods, vk uint32, err error) {
	held, key, err := config.ParseHotkey(hotkey)
	if err != nil {
		return 0, 0, err
	}
	for _, m := range held {
		mods |= hotkeyModBits[m]
	}
	if len(key) > 1 { // F1 to F11
		n, _ := strconv.Atoi(key[1:])
		return mods, uint32(0x70 + n - 1), nil
	}
	return mods, uint32(strings.ToUpper(key)[0]), nil
}

// hotkeyLabel is hotkey as people write it.
func hotkeyLabel(hotkey string) string {
	if hotkey == "" {
		return "None"
	}
	parts := strings.Split(hotkey, "+")
	for i, p := range parts {
		parts[i] = strings.ToUpper(p[:1]) + p[1:]
	}
	return strings.Join(parts, "+")
}

// What the settings offer for each hotkey. Any other is for the config file.
var (
	lockHotkeys   = []string{"", "win+alt+l", "ctrl+alt+l", "ctrl+alt+shift+l"}
	unlockHotkeys = []string{"", "win+alt+u", "ctrl+alt+u", "ctrl+alt+shift+u"}
)

// hotkeyChoices is choices and current, if that is another.
func hotkeyChoices(choices []string, current string) []string {
	if slices.Contains(choices, current) {
		return choices
	}
	return append(slices.Clone(choices), current)
}
