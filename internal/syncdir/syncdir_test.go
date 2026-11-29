package syncdir

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// elsewhere has no program sync anything.
func elsewhere(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	for _, env := range []string{"OneDrive", "OneDriveCommercial", "OneDriveConsumer", "APPDATA", "LOCALAPPDATA"} {
		t.Setenv(env, "")
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

func TestProvider(t *testing.T) {
	home := elsewhere(t)
	one, drop := filepath.Join(home, "one"), filepath.Join(home, "boxes")
	if got := Provider(filepath.Join(one, "vault.json")); got != "" {
		t.Errorf("a plain folder is synced by %q", got)
	}
	t.Setenv("OneDriveCommercial", one)
	appData := filepath.Join(home, "appdata")
	t.Setenv("APPDATA", appData)
	if err := os.MkdirAll(filepath.Join(appData, "Dropbox"), 0o700); err != nil {
		t.Fatal(err)
	}
	info, _ := json.Marshal(map[string]any{"personal": map[string]any{"path": drop}})
	if err := os.WriteFile(filepath.Join(appData, "Dropbox", "info.json"), info, 0o600); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		filepath.Join(one, "a", "vault.json"):                  "OneDrive",
		filepath.Join(home, "onedrive-not", "vault.json"):      "",
		filepath.Join(drop, "vault.json"):                      "Dropbox",
		filepath.Join(home, "Google Drive", "x", "vault.json"): "Google Drive",
		filepath.Join(home, "vault.json"):                      "",
	} {
		if got := Provider(path); got != want {
			t.Errorf("%s is synced by %q, want %q", path, got, want)
		}
	}
}

func TestConflictCopies(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"vault.json", "vault-LAPTOP.json", "vault (1).json", "vault (Ann's conflicted copy 2026-01-31).json",
		"vault-20260131.json", "vault.json.bak-20260131-101010", "vault-LAPTOP.json.merged-20260131-101010", "vaults.json", "other.json", "vault.json.tmp"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for _, p := range ConflictCopies(filepath.Join(dir, "vault.json")) {
		got = append(got, filepath.Base(p))
	}
	want := []string{"vault (1).json", "vault (Ann's conflicted copy 2026-01-31).json", "vault-LAPTOP.json"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}
