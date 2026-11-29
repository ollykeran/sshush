package tray

import (
	"bytes"
	"testing"

	"golang.org/x/sys/windows/registry"
)

// freshRegistry has the test start from, and leave, no settings.
func freshRegistry(t *testing.T) {
	t.Helper()
	clean := func() { deleteTree(settingsKey); deleteTree(runKey) }
	clean()
	t.Cleanup(clean)
}

func TestSettingsRoundTrip(t *testing.T) {
	freshRegistry(t)
	if b := loadSetting("Missing"); b != nil {
		t.Errorf("before anything is saved: %v", b)
	}
	saveSetting("Page", []byte{1, 2})
	if b := loadSetting("Page"); !bytes.Equal(b, []byte{1, 2}) {
		t.Errorf("loaded %v", b)
	}
	if b := loadSetting("Missing"); b != nil {
		t.Errorf("a missing value: %v", b)
	}
}

func TestThemeChoiceRoundTrip(t *testing.T) {
	freshRegistry(t)
	old := currentThemeChoice()
	t.Cleanup(func() { themeChoice.Store(old); applyAppMode() })
	if c := loadThemeChoice(); c != ThemeSystem {
		t.Errorf("unset: %q", c)
	}
	for _, c := range []ThemeChoice{ThemeDark, ThemeLight, ThemeSystem} {
		setThemeChoice(c)
		if got := loadThemeChoice(); got != c || currentThemeChoice() != c {
			t.Errorf("saved %q, loaded %q", c, got)
		}
	}
}

// runEntry is the sign-in entry, or "".
func runEntry(t *testing.T) string {
	t.Helper()
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	s, _, _ := k.GetStringValue(runValue)
	return s
}

func TestStartup(t *testing.T) {
	if packaged() {
		t.Skip("a packaged tray has no Run entry")
	}
	freshRegistry(t)
	want, err := startupCommand()
	if err != nil {
		t.Fatal(err)
	}
	refreshStartup()
	if startupEnabled() || runEntry(t) != "" {
		t.Error("refreshing added an entry")
	}
	// Off twice: there may be nothing to take away.
	for _, on := range []bool{true, false, false, true} {
		if err := setStartup(on); err != nil {
			t.Fatalf("setStartup(%v): %v", on, err)
		}
		if startupEnabled() != on || (runEntry(t) == want) != on {
			t.Errorf("after setStartup(%v): entry %q", on, runEntry(t))
		}
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	if err := k.SetStringValue(runValue, `"C:\old\sshush-tray.exe" --background`); err != nil {
		t.Fatal(err)
	}
	refreshStartup()
	if got := runEntry(t); got != want {
		t.Errorf("a stale entry became %q, want %q", got, want)
	}
}
