package tray

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ollykeran/sshush/internal/agent"
	"github.com/ollykeran/sshush/internal/config"
	"github.com/ollykeran/sshush/internal/sshushd"
)

// The agent locks the vault by itself, as [lock] in the config says. The Vault
// page edits that: what it changes is written there, and told to the running
// agent, so that it holds at once.

// idleChoices are the idle times the window offers, in minutes; 0 is never.
var idleChoices = []int{0, 5, 15, 30, 60}

// decodeLockPolicy reads what the tray kept in the registry while it was the
// tray that locked the vault, and reports whether b is that.
func decodeLockPolicy(b []byte) (config.LockConfig, bool) {
	if len(b) != 4 || b[0] != 1 {
		return config.LockConfig{}, false
	}
	return config.LockConfig{OnSessionLock: b[1] == 1, OnSleep: b[2] == 1, IdleMinutes: int(b[3])}, true
}

// migrateLockPolicy moves stored, what the tray kept in the registry, to the
// config file at path, unless that says something itself. done reports that
// the registry's copy is no longer needed, and applied that the agent is to
// be told of cfg.
func migrateLockPolicy(stored []byte, path string) (cfg config.LockConfig, applied, done bool, err error) {
	cfg, ok := decodeLockPolicy(stored)
	if !ok {
		return config.LockConfig{}, false, true, nil
	}
	_, present, err := config.ReadLock(path)
	if err != nil {
		return config.LockConfig{}, false, false, err
	}
	if present || cfg == (config.LockConfig{}) {
		return config.LockConfig{}, false, true, nil
	}
	if err := config.WriteLockToPath(path, cfg); err != nil {
		return config.LockConfig{}, false, false, err
	}
	return cfg, true, true, nil
}

// applyLockPolicy has the agent at socketPath lock by itself as cfg says from
// now on. applied is false when there is none, or it is one from before it
// could, which takes cfg when it starts.
func applyLockPolicy(socketPath string, cfg config.LockConfig) (applied bool, err error) {
	s, err := agent.Open(socketPath)
	if err != nil {
		return false, nil
	}
	defer s.Close()
	err = s.SetLockPolicy(sshushd.LockPolicy(cfg))
	if errors.Is(err, agent.ErrOpUnknown) || errors.Is(err, agent.ErrOpUnsupported) {
		return false, nil
	}
	return err == nil, err
}

// idleLabel names an idle choice for the drop-down.
func idleLabel(minutes int) string {
	switch {
	case minutes <= 0:
		return "Never"
	case minutes == 60:
		return "After 1 hour"
	case minutes%60 == 0:
		return fmt.Sprintf("After %d hours", minutes/60)
	}
	return fmt.Sprintf("After %d minutes", minutes)
}

// idleIndex is the drop-down position of minutes, choosing the nearest
// choice not longer than it for a value the list does not have.
func idleIndex(minutes int) int {
	best := 0
	for i, m := range idleChoices {
		if m <= minutes {
			best = i
		}
	}
	return best
}

// withLockChoices is old as the Vault page's controls now have it. What they
// cannot show is kept: an idle time of the file's own, until another is
// chosen, and the limit on how long the vault stays unlocked.
func withLockChoices(old config.LockConfig, session, sleep bool, idle int) config.LockConfig {
	p := old
	p.OnSessionLock, p.OnSleep = session, sleep
	if idle >= 0 && idle < len(idleChoices) && idle != idleIndex(old.IdleMinutes) {
		p.IdleMinutes = idleChoices[idle]
	}
	return p
}

// autoLockStatus says, in a line, when the vault now locks by itself.
func autoLockStatus(p config.LockConfig) string {
	var when []string
	if p.OnSessionLock {
		when = append(when, "when Windows locks")
	}
	if p.OnSleep {
		when = append(when, "when the PC sleeps")
	}
	if p.IdleMinutes > 0 {
		when = append(when, fmt.Sprintf("after %s without input", strings.TrimPrefix(idleLabel(p.IdleMinutes), "After ")))
	}
	if p.MaxUnlocked > 0 {
		when = append(when, "once it has been unlocked for "+lockDuration(p))
	}
	switch len(when) {
	case 0:
		return "The vault now locks only when you lock it."
	case 1:
		return "The vault now locks " + when[0] + "."
	}
	return "The vault now locks " + strings.Join(when[:len(when)-1], ", ") + " and " + when[len(when)-1] + "."
}

// lockDuration is p.MaxUnlocked without the zeroes time.Duration ends it in.
func lockDuration(p config.LockConfig) string {
	s := p.MaxUnlocked.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}
