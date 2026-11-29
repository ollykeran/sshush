package agent

import (
	"encoding/json"
	"fmt"
	"time"
)

// LockPolicy says when the agent locks by itself.
type LockPolicy struct {
	// OnSessionLock locks when the user's session locks, or is switched away
	// from, and OnSleep as the computer goes to sleep.
	OnSessionLock bool `json:"on_session_lock,omitempty"`
	OnSleep       bool `json:"on_sleep,omitempty"`
	// Idle locks after that long with no input at the computer, and
	// MaxUnlocked that long after it was unlocked; 0 never.
	Idle        time.Duration `json:"idle,omitempty"`
	MaxUnlocked time.Duration `json:"max_unlocked,omitempty"`
}

func (p LockPolicy) valid() bool { return p.Idle >= 0 && p.MaxUnlocked >= 0 }

func (p LockPolicy) String() string {
	return fmt.Sprintf("session=%t sleep=%t idle=%s max=%s", p.OnSessionLock, p.OnSleep, p.Idle, p.MaxUnlocked)
}

// LockPolicer is what keeps the agent's [LockPolicy]; see package autolock.
// Implementations are safe for concurrent use.
type LockPolicer interface {
	Policy() LockPolicy
	SetPolicy(LockPolicy)
}

// WithLockPolicer has l answer [OpLockPolicy].
func WithLockPolicer(l LockPolicer) ClientOption {
	return func(a *loggingAgent) { a.locker = l }
}

// LockPolicy returns when the agent locks by itself.
func (s *Session) LockPolicy() (LockPolicy, error) {
	var p LockPolicy
	err := s.jsonOp(OpLockPolicy, nil, &p)
	return p, err
}

// SetLockPolicy changes when the agent locks by itself, until it stops. An
// agent that never does reports [ErrOpUnknown] or [ErrOpUnsupported].
func (s *Session) SetLockPolicy(p LockPolicy) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = s.Op(OpLockPolicy, b)
	return err
}

// lockPolicy answers [OpLockPolicy], for those [OpEvents] is for. A change is
// recorded, one that is refused too.
func (a *loggingAgent) lockPolicy(start time.Time, payload []byte) []byte {
	change := len(payload) > 0
	e := Event{Op: EventExtension, Detail: "lock-policy"}
	if !a.frontEnd() {
		if change {
			a.record(start, e, ErrRefused)
		}
		return EncodeOpResponse(StatusRefused, nil)
	}
	if !change {
		data, err := json.Marshal(a.locker.Policy())
		if err != nil {
			return EncodeOpResponse(StatusInternal, nil)
		}
		return EncodeOpResponse(StatusOK, data)
	}
	var p LockPolicy
	if json.Unmarshal(payload, &p) != nil || !p.valid() {
		return EncodeOpResponse(StatusBadRequest, nil)
	}
	a.locker.SetPolicy(p)
	e.Detail += " " + p.String()
	a.record(start, e, nil)
	return OKResponse()
}
