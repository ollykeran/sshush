// Package approval decides whether the agent may sign: by rule, by what the
// user allowed before, or by asking the user through whichever front end
// listens (the tray, the TUI or 'sshush approve').
package approval

import (
	"slices"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
)

// Values of [approval].mode.
const (
	ModeOff      = "off"
	ModeNewApp   = "new-app"
	ModeEveryUse = "every-use"
)

// Values of [approval].method.
const (
	MethodClick = "click"
	MethodHello = "hello"
)

// Values of [approval].headless.
const (
	HeadlessDeny  = "deny"
	HeadlessAllow = "allow"
)

// Decision is what becomes of a request to sign.
type Decision int

// The decisions. Ask is answered by a grant, when there is one; AskAlways is
// put to the user every time.
const (
	Allow Decision = iota
	Deny
	Ask
	AskAlways
)

// Decide applies the rules to r: the key's own, then mode.
func Decide(mode string, r agent.SignRequest) Decision {
	forwarded := r.Client.Via == agent.ViaForwarded
	if forwarded {
		if r.Policy.Forward == agent.ForwardDeny {
			return Deny
		}
		if len(r.Policy.Hosts) > 0 && (r.Host == "" || !slices.Contains(r.Policy.Hosts, r.Host)) {
			return Deny
		}
	}
	switch {
	case r.Policy.Confirm:
		return AskAlways
	case r.Touch && !forwarded:
		return Allow // the security key asks
	case mode == ModeEveryUse:
		return AskAlways
	case mode == ModeNewApp, forwarded && r.Policy.Forward == agent.ForwardAsk:
		return Ask
	case mode == ModeOff:
		return Allow
	}
	return AskAlways // a mode there is not
}

// mayRunHeadless reports whether [approval].headless = "allow" covers r. It
// does not cover what the key itself says to ask about.
func mayRunHeadless(r agent.SignRequest) bool {
	return !r.Policy.Confirm && (r.Client.Via != agent.ViaForwarded || r.Policy.Forward != agent.ForwardAsk)
}

// scopes is how long each scope that is remembered lasts; 0 is until the
// agent is locked.
var scopes = map[string]time.Duration{
	agent.Scope15m:       15 * time.Minute,
	agent.Scope1h:        time.Hour,
	agent.ScopeUntilLock: 0,
}

// ValidScope reports whether scope is one there is.
func ValidScope(scope string) bool {
	_, remembered := scopes[scope]
	return remembered || scope == agent.ScopeOnce
}
