package config

import (
	"cmp"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/ollykeran/sshush/internal/style"
	"github.com/ollykeran/sshush/internal/utils"
)

// LockConfig is [lock]: when the agent locks its vault by itself. Its zero
// value, which is the default, is never.
type LockConfig struct {
	OnSessionLock bool          // when the session locks or is switched away from
	OnSleep       bool          // as the computer goes to sleep
	IdleMinutes   int           // after so long without input; 0 never
	MaxUnlocked   time.Duration // so long after it was unlocked; 0 never
}

type lockSection struct {
	OnSessionLock bool   `toml:"on_session_lock,omitempty"`
	OnSleep       bool   `toml:"on_sleep,omitempty"`
	IdleMinutes   int    `toml:"idle_minutes,omitempty"`
	MaxUnlocked   string `toml:"max_unlocked,omitempty"`
}

// maxIdleMinutes keeps idle_minutes to what Windows can measure: its count of
// milliseconds since the last input has 32 bits.
const maxIdleMinutes = 40 * 24 * 60

// lockExample is the generated config's commented-out [lock] header.
var lockExample = regexp.MustCompile(`(?m)^#[ \t]*\[lock\][ \t]*$`)

func lockFromFile(s *lockSection) (LockConfig, error) {
	if s == nil {
		return LockConfig{}, nil
	}
	cfg := LockConfig{OnSessionLock: s.OnSessionLock, OnSleep: s.OnSleep, IdleMinutes: s.IdleMinutes}
	if s.IdleMinutes < 0 || s.IdleMinutes > maxIdleMinutes {
		return LockConfig{}, style.NewOutput().Error(fmt.Sprintf("[lock].idle_minutes must be from 0 (never) to %d", maxIdleMinutes)).AsError()
	}
	if v := strings.TrimSpace(s.MaxUnlocked); v != "" && v != "0" && v != "0s" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Minute {
			return LockConfig{}, style.NewOutput().Error("[lock].max_unlocked must be a length of time of a minute or more, such as \"12h\", or \"0\" for none").AsError()
		}
		cfg.MaxUnlocked = d
	}
	return cfg, nil
}

// lockForFile is [lock] as written to a file: nothing when it is the default.
func lockForFile(cfg LockConfig) *lockSection {
	if cfg == (LockConfig{}) {
		return nil
	}
	return &lockSection{cfg.OnSessionLock, cfg.OnSleep, cfg.IdleMinutes, lifetimeForFile(cfg.MaxUnlocked)}
}

// ReadLock reads [lock] in the config file at path, and reports whether the
// file has one.
func ReadLock(path string) (cfg LockConfig, present bool, err error) {
	doc, err := readConfigDocument(path)
	if err != nil {
		return LockConfig{}, false, err
	}
	cfg, err = lockFromFile(doc.Lock)
	return cfg, doc.Lock != nil, err
}

// WriteLockToPath makes [lock] in the config file at path say cfg, editing
// only the lines that change (see WriteCoreSettingsToPath). The generated
// config's commented-out example of [lock] becomes the table.
func WriteLockToPath(path string, cfg LockConfig) error {
	return editConfigText(path, func(text string, doc configDocument) (string, error) {
		old, err := lockFromFile(doc.Lock)
		if err != nil || old == cfg {
			return text, err
		}
		if doc.Lock == nil {
			text = lockExample.ReplaceAllString(text, "[lock]")
		}
		// Each goes first in the table, so the last written is at the top.
		if cfg.MaxUnlocked != old.MaxUnlocked {
			text = setKey(text, "lock", "max_unlocked", fmt.Sprintf("max_unlocked = %q", cmp.Or(lifetimeForFile(cfg.MaxUnlocked), "0")))
		}
		if cfg.IdleMinutes != old.IdleMinutes {
			text = setKey(text, "lock", "idle_minutes", fmt.Sprintf("idle_minutes = %d", cfg.IdleMinutes))
		}
		if cfg.OnSleep != old.OnSleep {
			text = setKey(text, "lock", "on_sleep", fmt.Sprintf("on_sleep = %t", cfg.OnSleep))
		}
		if cfg.OnSessionLock != old.OnSessionLock {
			text = setKey(text, "lock", "on_session_lock", fmt.Sprintf("on_session_lock = %t", cfg.OnSessionLock))
		}
		return text, nil
	}, func(edited configDocument) error {
		if got, err := lockFromFile(edited.Lock); err != nil || got != cfg {
			return fmt.Errorf("edit config: could not set [lock] in %s; set it there by hand", utils.DisplayPath(path))
		}
		return nil
	})
}
