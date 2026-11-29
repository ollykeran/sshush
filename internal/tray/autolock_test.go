package tray

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ollykeran/sshush/internal/config"
)

func TestDecodeLockPolicy(t *testing.T) {
	for _, tc := range []struct {
		stored []byte
		want   config.LockConfig
		ok     bool
	}{
		{[]byte{1, 1, 0, 15}, config.LockConfig{OnSessionLock: true, IdleMinutes: 15}, true},
		{[]byte{1, 0, 1, 0}, config.LockConfig{OnSleep: true}, true},
		{nil, config.LockConfig{}, false},
		{[]byte{2, 1, 1, 5}, config.LockConfig{}, false},
		{[]byte{1, 1}, config.LockConfig{}, false},
	} {
		if got, ok := decodeLockPolicy(tc.stored); got != tc.want || ok != tc.ok {
			t.Errorf("%v: got %+v, %v", tc.stored, got, ok)
		}
	}
}

func TestMigrateLockPolicy(t *testing.T) {
	const base = "[agent]\nsocket_path = 'a.sock'\ntype = 'keys'\nkey_paths = []\n"
	stored := []byte{1, 1, 0, 30}
	for _, tc := range []struct {
		name, file    string
		stored        []byte
		want          config.LockConfig // in the file afterwards
		applied, done bool
	}{
		{"nothing kept", base, nil, config.LockConfig{}, false, true},
		{"moved", base, stored, config.LockConfig{OnSessionLock: true, IdleMinutes: 30}, true, true},
		{"never", base, []byte{1, 0, 0, 0}, config.LockConfig{}, false, true},
		{"the file says otherwise", base + "[lock]\non_sleep = true\n", stored, config.LockConfig{OnSleep: true}, false, true},
		{"the file says never", base + "[lock]\non_sleep = false\n", stored, config.LockConfig{}, false, true},
	} {
		path := filepath.Join(t.TempDir(), "config.toml")
		if err := os.WriteFile(path, []byte(tc.file), 0o600); err != nil {
			t.Fatal(err)
		}
		_, applied, done, err := migrateLockPolicy(tc.stored, path)
		if err != nil || applied != tc.applied || done != tc.done {
			t.Errorf("%s: applied %v, done %v, %v", tc.name, applied, done, err)
		}
		if cfg, err := config.LoadConfig(path); err != nil || cfg.Lock != tc.want {
			t.Errorf("%s: the file says %+v, %v", tc.name, cfg.Lock, err)
		}
	}
	// What cannot be moved is kept, to be moved another time.
	if _, applied, done, err := migrateLockPolicy(stored, filepath.Join(t.TempDir(), "none.toml")); err == nil || applied || done {
		t.Errorf("no file: applied %v, done %v, %v", applied, done, err)
	}
}

func TestApplyLockPolicyNoAgent(t *testing.T) {
	if ok, err := applyLockPolicy(filepath.Join(t.TempDir(), "nothing.sock"), config.LockConfig{}); ok || err != nil {
		t.Errorf("%v, %v", ok, err)
	}
}

func TestIdleChoices(t *testing.T) {
	want := map[int]string{0: "Never", 5: "After 5 minutes", 60: "After 1 hour", 120: "After 2 hours"}
	for m, label := range want {
		if got := idleLabel(m); got != label {
			t.Errorf("idleLabel(%d) = %q, want %q", m, got, label)
		}
	}
	for m, i := range map[int]int{0: 0, 5: 1, 20: 2, 30: 3, 999: 4} {
		if got := idleIndex(m); got != i {
			t.Errorf("idleIndex(%d) = %d, want %d", m, got, i)
		}
	}
}

// Ticking one box leaves alone what the page cannot show.
func TestWithLockChoices(t *testing.T) {
	old := config.LockConfig{IdleMinutes: 20, MaxUnlocked: 12 * time.Hour}
	want := old
	want.OnSleep = true
	if got := withLockChoices(old, false, true, idleIndex(20)); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if got := withLockChoices(old, false, false, 1); got.IdleMinutes != 5 || got.MaxUnlocked != old.MaxUnlocked {
		t.Errorf("another idle time: %+v", got)
	}
	if got := withLockChoices(old, false, false, -1); got != old {
		t.Errorf("no choice: %+v", got)
	}
}

func TestAutoLockStatus(t *testing.T) {
	for p, want := range map[config.LockConfig]string{
		{}:                                   "The vault now locks only when you lock it.",
		{OnSleep: true}:                      "The vault now locks when the PC sleeps.",
		{OnSessionLock: true, OnSleep: true}: "The vault now locks when Windows locks and when the PC sleeps.",
		{OnSessionLock: true, OnSleep: true, IdleMinutes: 15}: "The vault now locks when Windows locks, when the PC sleeps and after 15 minutes without input.",
		{IdleMinutes: 60}:                "The vault now locks after 1 hour without input.",
		{MaxUnlocked: 12 * time.Hour}:    "The vault now locks once it has been unlocked for 12h.",
		{MaxUnlocked: 90 * time.Minute}:  "The vault now locks once it has been unlocked for 1h30m.",
		{MaxUnlocked: 100 * time.Second}: "The vault now locks once it has been unlocked for 1m40s.",
		{MaxUnlocked: 20 * time.Minute}:  "The vault now locks once it has been unlocked for 20m.",
	} {
		if got := autoLockStatus(p); got != want {
			t.Errorf("%+v: got %q, want %q", p, got, want)
		}
	}
}
