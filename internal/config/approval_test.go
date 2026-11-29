package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func loadApproval(t *testing.T, agentLine, section string) (Config, string, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	text := "[agent]\nsocket_path = 'a.sock'\ntype = 'keys'\nkey_paths = []\n" + agentLine + "\n" + section
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	return cfg, path, err
}

func TestApprovalSection(t *testing.T) {
	if cfg, _, err := loadApproval(t, "", ""); err != nil || cfg.Approval != DefaultApproval || cfg.DefaultLifetime != 0 {
		t.Errorf("left out: %+v, %v", cfg.Approval, err)
	}
	want := ApprovalConfig{Mode: "every-use", Method: "click", Remember: "15m", Headless: "allow"}
	cfg, path, err := loadApproval(t, "default_lifetime = '8h'", "[approval]\nmode = 'every-use'\nremember = '15m'\nheadless = 'allow'\n")
	if err != nil || cfg.Approval != want || cfg.DefaultLifetime != 8*time.Hour {
		t.Fatalf("%+v, %v, %v", cfg.Approval, cfg.DefaultLifetime, err)
	}
	// Choosing a theme rewrites the file; both must survive it.
	if err := WriteThemeToPath(path, "dracula", nil); err != nil {
		t.Fatal(err)
	}
	if cfg, err := LoadConfig(path); err != nil || cfg.Approval != want || cfg.DefaultLifetime != 8*time.Hour {
		t.Errorf("after a theme change: %+v, %v, %v", cfg.Approval, cfg.DefaultLifetime, err)
	}
	for _, bad := range []string{"mode = 'on'", "method = 'x'", "remember = '2h'", "headless = 'ask'"} {
		if _, _, err := loadApproval(t, "", "[approval]\n"+bad+"\n"); err == nil || !strings.Contains(err.Error(), "[approval]") {
			t.Errorf("%s: err = %v", bad, err)
		}
	}
	for _, bad := range []string{"8", "-1h", "1ms", "soon"} {
		if _, _, err := loadApproval(t, "default_lifetime = '"+bad+"'", ""); err == nil {
			t.Errorf("default_lifetime %q: no error", bad)
		}
	}
}

func TestWriteCoreSettings_approval(t *testing.T) {
	_, path, err := loadApproval(t, "", "\n# [approval]\n# mode = \"off\"\n\n[theme]\nname = 'default'\n")
	if err != nil {
		t.Fatal(err)
	}
	s, err := ReadCoreSettings(path)
	if err != nil || s.ApprovalMode != "off" {
		t.Fatalf("%+v, %v", s, err)
	}
	s.ApprovalMode = "new-app"
	if err := WriteCoreSettingsToPath(path, s); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if text := string(data); strings.Count(text, "[approval]") != 1 || !strings.Contains(text, "[approval]\nmode = \"new-app\"\n") {
		t.Errorf("file:\n%s", text)
	}
	if cfg, err := LoadConfig(path); err != nil || cfg.Approval.Mode != "new-app" {
		t.Errorf("%+v, %v", cfg.Approval, err)
	}
}
