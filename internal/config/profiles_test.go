package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ollykeran/sshush/internal/platform"
)

// profiled writes a config with two profiles, one with an agent of its own.
func profiled(t *testing.T) (path, dir string) {
	t.Helper()
	t.Setenv(ProfileEnv, "")
	dir = t.TempDir()
	path = filepath.Join(dir, "config.toml")
	text := "# mine\n[agent]\ntype = 'vault'\nkey_paths = ['k']\nsocket_path = '" + filepath.Join(dir, "main.sock") + "'\n\n" +
		"[vault]\nvault_path = '" + filepath.Join(dir, "vault.json") + "'\n\n" +
		"[profiles.work]\nvault_path = '" + filepath.Join(dir, "work.json") + "'\nsocket_path = 'work.sock'\n\n" +
		"[profiles.club]\nvault_path = '" + filepath.Join(dir, "club.json") + "'\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, dir
}

func load(t *testing.T, path string) Config {
	t.Helper()
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestProfiles(t *testing.T) {
	path, dir := profiled(t)
	in := func(name string) string { return filepath.Join(dir, name) }
	cfg := load(t, path)
	if cfg.VaultPath != in("vault.json") || cfg.ActiveProfile() != DefaultProfile || cfg.HelloName() != "" {
		t.Errorf("with none chosen: %q, %q", cfg.VaultPath, cfg.ActiveProfile())
	}
	if got := cfg.ProfileNames(); !slices.Equal(got, []string{"default", "club", "work"}) {
		t.Errorf("names %v", got)
	}

	if err := WriteActiveProfile(path, "work"); err != nil {
		t.Fatal(err)
	}
	cfg = load(t, path)
	// The main agent serves it, where it always is.
	if cfg.VaultPath != in("work.json") || cfg.SocketPath != in("main.sock") || cfg.OwnAgent || cfg.ActiveProfile() != "work" || cfg.HelloName() != "work" {
		t.Errorf("work: %+v", cfg)
	}
	if v, _ := cfg.ProfileVault(DefaultProfile); v != in("vault.json") {
		t.Errorf("the default's vault is %q", v)
	}
	data, err := MarshalConfig(cfg)
	if err != nil || !strings.Contains(string(data), "vault.json") || !strings.Contains(string(data), `profile = "work"`) {
		t.Errorf("marshalled, %v:\n%s", err, data)
	}
	if err := WriteActiveProfile(path, DefaultProfile); err != nil {
		t.Fatal(err)
	}
	if cfg = load(t, path); cfg.VaultPath != in("vault.json") || cfg.Profile != "" {
		t.Errorf("back to the default: %+v", cfg)
	}
	if err := WriteActiveProfile(path, "nobody"); err == nil {
		t.Error("a profile that is not there was made active")
	}
	if text, _ := os.ReadFile(path); !strings.HasPrefix(string(text), "# mine\n[agent]\n") {
		t.Errorf("the file became\n%s", text)
	}
}

func TestProfiles_env(t *testing.T) {
	path, dir := profiled(t)
	t.Setenv(ProfileEnv, "work")
	cfg := load(t, path)
	if cfg.SocketPath != filepath.Join(dir, "work.sock") || cfg.VaultPath != filepath.Join(dir, "work.json") || !cfg.OwnAgent {
		t.Errorf("got %+v", cfg)
	}
	if cfg.PageantEmulation || cfg.CygwinSocket != "" || cfg.HyperVPort != 0 || len(cfg.KeyPaths) != 0 {
		t.Error("a second agent takes what there can be only one of")
	}
	for _, name := range []string{"club", "nobody"} {
		t.Setenv(ProfileEnv, name)
		if _, err := LoadConfig(path); err == nil {
			t.Errorf("%s, which has no agent of its own, was taken for one", name)
		}
	}
	// What is no name is nobody's: it must not become part of a file's name.
	for _, name := range []string{"../x", "a b", "", "default"} {
		t.Setenv(ProfileEnv, name)
		if cfg := load(t, path); cfg.OwnAgent || EnvProfile() != "" {
			t.Errorf("%q was taken for a profile", name)
		}
	}
	// The active one, with no endpoint of its own, is the main agent's.
	t.Setenv(ProfileEnv, "")
	if err := WriteActiveProfile(path, "club"); err != nil {
		t.Fatal(err)
	}
	t.Setenv(ProfileEnv, "club")
	if cfg := load(t, path); cfg.OwnAgent || cfg.SocketPath != filepath.Join(dir, "main.sock") {
		t.Errorf("got %+v", cfg)
	}
}

func TestWriteProfile(t *testing.T) {
	path, _ := profiled(t)
	if err := WriteProfile(path, "extra", Profile{VaultPath: `C:\x\it's.json`, SocketPath: platform.SSHushPipeName + "-extra"}); err != nil {
		t.Fatal(err)
	}
	if got := load(t, path).Profiles["extra"]; !strings.HasSuffix(got.VaultPath, `it's.json`) {
		t.Errorf("got %+v", got)
	}
	for _, name := range []string{"extra", "default", "a b", "", "a.b", strings.Repeat("a", 65)} {
		if err := WriteProfile(path, name, Profile{VaultPath: "v"}); err == nil {
			t.Errorf("%q was added", name)
		}
	}
	if err := WriteProfile(path, "novault", Profile{}); err == nil {
		t.Error("a profile with no vault was added")
	}
}

func TestTrackUse(t *testing.T) {
	path, _ := profiled(t)
	if !load(t, path).TrackUse {
		t.Error("it is off")
	}
	data, _ := os.ReadFile(path)
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), "[agent]", "[agent]\ntrack_use = false", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := load(t, path)
	if cfg.TrackUse {
		t.Error("it is on")
	}
	if out, err := MarshalConfig(cfg); err != nil || !strings.Contains(string(out), "track_use = false") {
		t.Errorf("marshalled %s, %v", out, err)
	}
}
