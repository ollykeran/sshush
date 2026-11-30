package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func loadLock(t *testing.T, section string) (LockConfig, string, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("[agent]\nsocket_path = 'a.sock'\ntype = 'keys'\nkey_paths = []\n"+section), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	return cfg.Lock, path, err
}

func TestLockSection(t *testing.T) {
	if got, _, err := loadLock(t, ""); err != nil || got != (LockConfig{}) {
		t.Errorf("left out: %+v, %v", got, err)
	}
	got, path, err := loadLock(t, "[lock]\non_session_lock = true\non_sleep = true\nidle_minutes = 15\nmax_unlocked = '12h'\n")
	want := LockConfig{OnSessionLock: true, OnSleep: true, IdleMinutes: 15, MaxUnlocked: 12 * time.Hour}
	if err != nil || got != want {
		t.Errorf("got %+v, %v, want %+v", got, err, want)
	}
	if got, present, err := ReadLock(path); err != nil || !present || got != want {
		t.Errorf("ReadLock: %+v, %v, %v", got, present, err)
	}
	for _, none := range []string{"max_unlocked = '0'", "max_unlocked = ''", "idle_minutes = 0"} {
		if got, _, err := loadLock(t, "[lock]\n"+none+"\n"); err != nil || got != (LockConfig{}) {
			t.Errorf("%s: %+v, %v", none, got, err)
		}
	}
	for _, bad := range []string{"idle_minutes = -1", "idle_minutes = 99999999", "max_unlocked = '12'", "max_unlocked = '1s'", "max_unlocked = '-2h'"} {
		if _, _, err := loadLock(t, "[lock]\n"+bad+"\n"); err == nil || !strings.Contains(err.Error(), "[lock]") {
			t.Errorf("%s: err = %v", bad, err)
		}
	}
}

// Choosing a theme rewrites the file; what [lock] says must survive it.
func TestLockSection_survivesThemeChange(t *testing.T) {
	want, path, err := loadLock(t, "[lock]\non_sleep = true\nmax_unlocked = '1h30m'\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, preset := range []string{"dracula", ""} {
		var custom *ThemeSection
		if preset == "" {
			custom = &ThemeSection{Text: "#ffffff"}
		}
		if err := WriteThemeToPath(path, preset, custom); err != nil {
			t.Fatal(err)
		}
		if cfg, err := LoadConfig(path); err != nil || cfg.Lock != want {
			t.Errorf("after a theme change: %+v, %v", cfg.Lock, err)
		}
	}
}

func TestWriteLock(t *testing.T) {
	generated := filepath.Join(t.TempDir(), "config.toml")
	if err := WriteDefaultConfigFile(generated, false); err != nil {
		t.Fatal(err)
	}
	_, plain, _ := loadLock(t, "# mine\n[theme]\nname = 'dracula' # keep\n")
	_, set, _ := loadLock(t, "[lock]\nidle_minutes = 7 # keep\n[log]\nkeep = 7\n")
	for _, path := range []string{generated, plain, set} {
		before, err := LoadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []LockConfig{
			{OnSessionLock: true},
			{OnSessionLock: true, OnSleep: true, IdleMinutes: 5, MaxUnlocked: 12 * time.Hour},
			{IdleMinutes: 60},
			{},
		} {
			if err := WriteLockToPath(path, want); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadConfig(path)
			if err != nil || cfg.Lock != want {
				t.Errorf("%s: %+v, %v, want %+v", path, cfg.Lock, err, want)
			}
			if cfg.Log != before.Log || cfg.Theme != before.Theme || cfg.SocketPath != before.SocketPath {
				t.Errorf("%s: other settings changed", path)
			}
		}
		text, _ := os.ReadFile(path)
		if n := strings.Count("\n"+string(text), "\n[lock]"); n != 1 {
			t.Errorf("%s: %d [lock] tables:\n%s", path, n, text)
		}
	}
}
