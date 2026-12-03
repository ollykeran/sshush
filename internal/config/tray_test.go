package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const trayBase = "# mine\r\n[agent]\r\ntype = \"keys\"\r\nsocket_path = \"/tmp/a.sock\"\r\nkey_paths = []\r\n"

func TestWriteTray(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(trayBase+"\r\n# [tray]\r\n# terminal = \"wt\"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []TrayConfig{
		{HotkeyLock: "win+alt+l", HotkeyUnlock: "win+f9", Terminal: `custom:"C:\my term.exe" -e ssh %h`, PuTTY: true, CheckUpdates: true, FlashOnUse: true},
		{Terminal: TerminalWT, CheckUpdates: true},
		{Terminal: "custom:alacritty -e %c", MobaXterm: true, MobaXtermOpen: MobaXtermOpenSSH, WSL: true},
		{MobaXterm: true},
		{},
	} {
		if err := WriteTrayToPath(path, c); err != nil {
			t.Fatal(err)
		}
		if got, err := ReadTray(path); err != nil || got != c {
			t.Errorf("wrote %+v, read %+v, %v", c, got, err)
		}
		if cfg, err := LoadConfig(path); err != nil || cfg.Tray != c {
			t.Errorf("loaded %+v, %v", cfg.Tray, err)
		}
	}
	data, _ := os.ReadFile(path)
	if text := string(data); !strings.HasPrefix(text, "# mine\r\n") || strings.Count(text, "[tray]") != 1 {
		t.Errorf("the file became:\n%s", text)
	}
}

func TestTrayRejects(t *testing.T) {
	for _, line := range []string{
		`hotkey_lock = "l"`, `hotkey_unlock = "win+l"`, `terminal = "cmd"`, `terminal = "custom:x"`, `terminal = "custom: %h"`, `terminal = "custom:%c x"`, `mobaxterm_open = "putty"`,
		"hotkey_lock = \"win+alt+l\"\nhotkey_unlock = \"Alt+Win+L\"",
	} {
		path := filepath.Join(t.TempDir(), "config.toml")
		if err := os.WriteFile(path, []byte(trayBase+"[tray]\n"+line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(path); err == nil {
			t.Errorf("%s was taken", line)
		}
	}
}

func TestTraySurvivesMarshal(t *testing.T) {
	want := TrayConfig{HotkeyLock: "win+alt+l", Terminal: "conhost", PuTTY: true, MobaXterm: true, MobaXtermOpen: MobaXtermOpenSSH, WSL: true}
	data, err := MarshalConfig(Config{AgentType: AgentTypeKeys, SocketPath: "/tmp/a.sock", Tray: want})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := LoadConfig(path); err != nil || cfg.Tray != want {
		t.Errorf("got %+v, %v", cfg.Tray, err)
	}
}
