package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
)

// Values of [tray].terminal. Left out, it is wt where there is one, else
// conhost.
const (
	TerminalWT      = "wt"
	TerminalConhost = "conhost"
	// TerminalCustom is followed by a command line, with %h where the host
	// goes, or %c where the whole command goes.
	TerminalCustom = "custom:"
)

// Values of [tray].mobaxterm_open: how a MobaXterm session is opened.
const (
	MobaXtermOpenApp = ""    // in MobaXterm
	MobaXtermOpenSSH = "ssh" // with OpenSSH, in the terminal
)

// TrayConfig is [tray]: what the tray does, beyond what it keeps for itself
// in the registry, such as where its window was. Its zero value is the default.
type TrayConfig struct {
	HotkeyLock   string // such as "win+alt+l", or "" for none
	HotkeyUnlock string
	Terminal     string // "" for automatic, or a Terminal value
	PuTTY        bool   // PuTTY's saved sessions are under Connections
	CheckUpdates bool   // asks GitHub once a day for a newer release
	FlashOnUse   bool   // the icon flashes when a key is used
	MobaXterm    bool   // MobaXterm's SSH sessions are under Connections
	// MobaXtermOpen is a MobaXtermOpen value.
	MobaXtermOpen string
	WSL           bool // the hosts of WSL distros set up with sshush are too
}

type traySection struct {
	HotkeyLock    string `toml:"hotkey_lock,omitempty"`
	HotkeyUnlock  string `toml:"hotkey_unlock,omitempty"`
	Terminal      string `toml:"terminal,omitempty"`
	PuTTY         bool   `toml:"putty_sessions,omitempty"`
	CheckUpdates  bool   `toml:"check_updates,omitempty"`
	FlashOnUse    bool   `toml:"flash_on_use,omitempty"`
	MobaXterm     bool   `toml:"mobaxterm_sessions,omitempty"`
	MobaXtermOpen string `toml:"mobaxterm_open,omitempty"`
	WSL           bool   `toml:"wsl_hosts,omitempty"`
}

// trayExample is the generated config's commented-out [tray] header.
var trayExample = regexp.MustCompile(`(?m)^#[ \t]*\[tray\][ \t]*$`)

// hotkeyMods are the keys a hotkey is held with, in the order they are written.
var hotkeyMods = []string{"win", "ctrl", "alt", "shift"}

// ParseHotkey reads a hotkey such as "Win+Alt+L": the keys held, in lower case
// and the order they are written in, and the letter, digit or function key
// pressed. A hotkey takes the key from every program, so it needs two keys held,
// or Win with a function key.
func ParseHotkey(s string) (mods []string, key string, err error) {
	bad := func(why string) ([]string, string, error) {
		return nil, "", fmt.Errorf("%q is not a hotkey: %s", s, why)
	}
	parts := strings.Split(strings.ToLower(strings.ReplaceAll(s, " ", "")), "+")
	key = parts[len(parts)-1]
	for _, m := range parts[:len(parts)-1] {
		if !slices.Contains(hotkeyMods, m) || slices.Contains(mods, m) {
			return bad("it is to be Win, Ctrl, Alt or Shift, each at most once, and then a key")
		}
		mods = append(mods, m)
	}
	slices.SortFunc(mods, func(a, b string) int { return slices.Index(hotkeyMods, a) - slices.Index(hotkeyMods, b) })
	if !hotkeyKey.MatchString(key) {
		return bad("the last is to be a letter, a digit or F1 to F11")
	}
	if len(mods) < 2 && !(len(key) > 1 && slices.Contains(mods, "win")) {
		return bad("hold at least two of Win, Ctrl, Alt and Shift with it")
	}
	return mods, key, nil
}

// F12 is kept for debuggers.
var hotkeyKey = regexp.MustCompile(`^([a-z0-9]|f[1-9]|f1[01])$`)

// hotkeyFromFile is a hotkey as it is kept, or "".
func hotkeyFromFile(s string) (string, error) {
	if strings.TrimSpace(s) == "" {
		return "", nil
	}
	mods, key, err := ParseHotkey(s)
	if err != nil {
		return "", err
	}
	return strings.Join(append(mods, key), "+"), nil
}

// CheckTerminal is why s cannot be [tray].terminal, or nil.
func CheckTerminal(s string) error {
	if s == "" || s == TerminalWT || s == TerminalConhost {
		return nil
	}
	command, custom := strings.CutPrefix(s, TerminalCustom)
	switch {
	case !custom:
		return fmt.Errorf("the terminal must be %q, %q, or %q and a command", TerminalWT, TerminalConhost, TerminalCustom)
	case !strings.Contains(command, "%h") && !strings.Contains(command, "%c"):
		return fmt.Errorf("the terminal's command needs %%h where the host goes, or %%c where the command goes")
	case strings.HasPrefix(strings.TrimSpace(command), "%h"), strings.HasPrefix(strings.TrimSpace(command), "%c"):
		return fmt.Errorf("the terminal's command starts with the host, not a program")
	case strings.ContainsAny(command, "\r\n\x00"):
		return fmt.Errorf("the terminal's command is more than a line")
	}
	return nil
}

func trayFromFile(s *traySection) (TrayConfig, error) {
	if s == nil {
		return TrayConfig{}, nil
	}
	cfg := TrayConfig{Terminal: strings.TrimSpace(s.Terminal), PuTTY: s.PuTTY, CheckUpdates: s.CheckUpdates, FlashOnUse: s.FlashOnUse,
		MobaXterm: s.MobaXterm, MobaXtermOpen: strings.TrimSpace(s.MobaXtermOpen), WSL: s.WSL}
	fail := func(key string, err error) (TrayConfig, error) {
		return TrayConfig{}, style.NewOutput().Error("[tray]." + key + ": " + err.Error()).AsError()
	}
	var err error
	if cfg.HotkeyLock, err = hotkeyFromFile(s.HotkeyLock); err != nil {
		return fail("hotkey_lock", err)
	}
	if cfg.HotkeyUnlock, err = hotkeyFromFile(s.HotkeyUnlock); err != nil {
		return fail("hotkey_unlock", err)
	}
	if cfg.HotkeyLock != "" && cfg.HotkeyLock == cfg.HotkeyUnlock {
		return fail("hotkey_unlock", fmt.Errorf("it is the same as hotkey_lock"))
	}
	if err := CheckTerminal(cfg.Terminal); err != nil {
		return fail("terminal", err)
	}
	if cfg.MobaXtermOpen != MobaXtermOpenApp && cfg.MobaXtermOpen != MobaXtermOpenSSH {
		return fail("mobaxterm_open", fmt.Errorf("it is to be %q, or left out to open sessions in MobaXterm", MobaXtermOpenSSH))
	}
	return cfg, nil
}

// trayForFile is [tray] as written to a file: nothing when it is the default.
func trayForFile(cfg TrayConfig) *traySection {
	if cfg == (TrayConfig{}) {
		return nil
	}
	return &traySection{cfg.HotkeyLock, cfg.HotkeyUnlock, cfg.Terminal, cfg.PuTTY, cfg.CheckUpdates, cfg.FlashOnUse, cfg.MobaXterm, cfg.MobaXtermOpen, cfg.WSL}
}

// ReadTray reads [tray] in the config file at path.
func ReadTray(path string) (TrayConfig, error) {
	doc, err := readConfigDocument(path)
	if err != nil {
		return TrayConfig{}, err
	}
	return trayFromFile(doc.Tray)
}

// WriteTrayToPath makes [tray] in the config file at path say cfg, editing
// only the lines that change, as WriteLockToPath does.
func WriteTrayToPath(path string, cfg TrayConfig) error {
	return editConfigText(path, func(text string, doc configDocument) (string, error) {
		old, err := trayFromFile(doc.Tray)
		if err != nil || old == cfg {
			return text, err
		}
		if doc.Tray == nil {
			text = trayExample.ReplaceAllString(text, "[tray]")
		}
		// Each goes first in the table, so the last written is at the top.
		for _, f := range []struct {
			key      string
			old, new bool
		}{
			{"flash_on_use", old.FlashOnUse, cfg.FlashOnUse}, {"check_updates", old.CheckUpdates, cfg.CheckUpdates},
			{"wsl_hosts", old.WSL, cfg.WSL}, {"mobaxterm_sessions", old.MobaXterm, cfg.MobaXterm}, {"putty_sessions", old.PuTTY, cfg.PuTTY},
		} {
			if f.old != f.new {
				text = setKey(text, "tray", f.key, fmt.Sprintf("%s = %t", f.key, f.new))
			}
		}
		for _, f := range []struct{ key, old, new string }{
			{"mobaxterm_open", old.MobaXtermOpen, cfg.MobaXtermOpen}, {"terminal", old.Terminal, cfg.Terminal}, {"hotkey_unlock", old.HotkeyUnlock, cfg.HotkeyUnlock}, {"hotkey_lock", old.HotkeyLock, cfg.HotkeyLock},
		} {
			if f.old != f.new {
				text = setKey(text, "tray", f.key, optionalLine(f.key, f.new))
			}
		}
		return text, nil
	}, func(edited configDocument) error {
		if got, err := trayFromFile(edited.Tray); err != nil || got != cfg {
			return fmt.Errorf("edit config: could not set [tray] in %s; set it there by hand", utils.DisplayPath(path))
		}
		return nil
	})
}
