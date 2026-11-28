package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadLog(t *testing.T, section string) (LogConfig, string, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("[agent]\nsocket_path = 'a.sock'\ntype = 'keys'\nkey_paths = []\n"+section), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	return cfg.Log, path, err
}

func TestLogSection(t *testing.T) {
	if got, _, err := loadLog(t, ""); err != nil || got != DefaultLog {
		t.Errorf("left out: %+v, %v", got, err)
	}
	all := "[log]\nlevel = 'debug'\nfile = 'x.log'\nmax_size_mb = 2\nkeep = 0\nlist_requests = true\nevent_log = true\n"
	got, path, err := loadLog(t, all)
	want := LogConfig{Level: "debug", File: filepath.Join(filepath.Dir(path), "x.log"), MaxSizeMB: 2, ListRequests: true, EventLog: true}
	if err != nil || got != want {
		t.Errorf("got %+v, %v, want %+v", got, err, want)
	}
	for _, bad := range []string{"level = 'loud'", "max_size_mb = 0", "max_size_mb = 99999", "keep = -1"} {
		if _, _, err := loadLog(t, "[log]\n"+bad+"\n"); err == nil || !strings.Contains(err.Error(), "[log]") {
			t.Errorf("%s: err = %v", bad, err)
		}
	}
}

// Choosing a theme rewrites the file; what [log] says must survive it.
func TestLogSection_survivesThemeChange(t *testing.T) {
	want, path, err := loadLog(t, "[log]\nlevel = 'off'\nkeep = 0\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, custom := range []*ThemeSection{nil, {Text: "#ffffff"}} {
		preset := "dracula"
		if custom != nil {
			preset = ""
		}
		if err := WriteThemeToPath(path, preset, custom); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadConfig(path)
		if err != nil || cfg.Log != want {
			t.Errorf("after a theme change: %+v, %v, want %+v", cfg.Log, err, want)
		}
	}
}

func TestWriteLogLevel(t *testing.T) {
	generated := filepath.Join(t.TempDir(), "config.toml")
	if err := WriteDefaultConfigFile(generated, false); err != nil {
		t.Fatal(err)
	}
	_, plain, _ := loadLog(t, "# mine\n[theme]\nname = 'dracula' # keep\n")
	_, set, _ := loadLog(t, "[log]\nkeep = 7 # keep\nlevel = 'info'\nlist_requests = true\n[theme]\nname = 'dracula'\n")
	for _, path := range []string{generated, plain, set} {
		before, err := LoadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		comments := func() int { b, _ := os.ReadFile(path); return strings.Count(string(b), "#") }
		n := comments()
		for _, tc := range []struct {
			level string
			list  bool
		}{{"debug", false}, {"info", true}, {"off", false}, {"info", false}} {
			if err := WriteLogLevelToPath(path, tc.level, tc.list); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadConfig(path)
			if err != nil || cfg.Log.Level != tc.level || cfg.Log.ListRequests != tc.list {
				t.Errorf("%s: %+v, %v", path, cfg.Log, err)
			}
			if cfg.Log.Keep != before.Log.Keep || cfg.Theme != before.Theme || cfg.SocketPath != before.SocketPath {
				t.Errorf("%s: other settings changed", path)
			}
		}
		if got := comments(); got < n-1 { // the example's header is one
			t.Errorf("%s: lost comments, %d of %d", path, got, n)
		}
	}
}
