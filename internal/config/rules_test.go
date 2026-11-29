package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const ruleBase = "# top\n[agent]\ntype = \"keys\"\nsocket_path = \"/tmp/s\"\nkey_paths = []\n"

func TestWriteKeyRule(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	text := ruleBase + "\n# work\n[[agent.rules]]\nkey = 'SHA256:a/b'\nhosts = [\n  'old', # why\n]\n# about the next\n\n[vault]\nvault_path = '/v'\n"
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(text, "\n", "\r\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	step := func(names, hosts []string, want ...KeyRule) string {
		t.Helper()
		if err := WriteKeyRule(path, names, hosts); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(cfg.Rules, want) {
			t.Errorf("rules = %v, want %v", cfg.Rules, want)
		}
		data, _ := os.ReadFile(path)
		got := string(data)
		for _, keep := range []string{"# top\r\n", "# work\r\n", "# about the next\r\n", "vault_path = '/v'\r\n"} {
			if !strings.Contains(got, keep) {
				t.Errorf("lost %q:\n%s", keep, got)
			}
		}
		return got
	}
	first := KeyRule{"SHA256:a/b", []string{"github.com", "*.corp"}}
	second := KeyRule{"home", []string{"h"}}
	step([]string{"SHA256:a/b", "work"}, first.Hosts, first)
	step([]string{"home"}, second.Hosts, first, second)
	step([]string{"SHA256:z", "home"}, []string{"h2"}, first, KeyRule{"home", []string{"h2"}})
	step([]string{"SHA256:a/b"}, nil, KeyRule{"home", []string{"h2"}})
	if got := step([]string{"home"}, nil); strings.Contains(got, "rules") {
		t.Errorf("left\n%s", got)
	}
	step([]string{"none"}, nil)
	if err := WriteKeyRule(path, []string{"x"}, []string{"two words"}); err == nil {
		t.Error("took a host that is not one")
	}
}

func TestRules_survivesOtherEdits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	rule := "[[agent.rules]]\nkey = 'k'\nhosts = ['h']\n"
	if err := os.WriteFile(path, []byte(ruleBase+rule), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := ReadCoreSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	s.SearchDirs = []string{"/d"}
	if err := WriteCoreSettingsToPath(path, s); err != nil {
		t.Fatal(err)
	}
	if err := WriteThemeToPath(path, "dracula", nil); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil || len(cfg.Rules) != 1 || len(cfg.SearchDirs) != 1 {
		t.Fatalf("%+v, %v", cfg, err)
	}
	for _, bad := range []string{"[[agent.rules]]\nhosts = ['h']\n", "[[agent.rules]]\nkey = 'k'\nhosts = ['a b']\n"} {
		if err := os.WriteFile(path, []byte(ruleBase+bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(path); err == nil {
			t.Errorf("loaded %q", bad)
		}
	}
}
