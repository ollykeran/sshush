package approval

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ollykeran/sshush/internal/agent"
)

const (
	// defaultTimeout is how long a request waits for the user.
	defaultTimeout = 30 * time.Second
	// maxPending keeps a flood of requests from filling the screen.
	maxPending = 8
	// listenerGrace is how long after its last request a front end is still
	// taken to be listening: it is between two.
	listenerGrace = 3 * time.Second
)

// Why a request to sign was refused.
var (
	ErrDenied     = errors.New("agent: denied by the user")
	ErrTimeout    = errors.New("agent: not approved in time")
	ErrHeadless   = errors.New("agent: needs approval, and nothing is running to ask for it")
	ErrTooMany    = errors.New("agent: too many requests are waiting for approval")
	ErrForwarding = errors.New("agent: the key's forwarding policy does not allow this")
	ErrLocked     = errors.New("agent: locked while waiting for approval")
	ErrUnverified = errors.New("agent: the user could not be verified")
	ErrNotHeld    = errors.New("agent: key not found")
)

// Options is the [approval] section of the config.
type Options struct {
	Mode     string
	Method   string
	Remember string
	Headless string
	// SkipTouch asks nothing about a key in a security key, which has to be
	// touched, unless the key's policy does or the request was forwarded.
	SkipTouch bool
	// Timeout is how long a request waits; 0 is the default.
	Timeout time.Duration
	// Verify makes sure of the user, for MethodHello. It is called in this
	// process, so that no front end can say it was done when it was not.
	Verify func(message string) error
	// Changed, when set, is called when what Pending returns changes. It must
	// not call the Broker.
	Changed func()
}

// Broker is the agent's [agent.Approver].
type Broker struct {
	o Options

	mu        sync.Mutex
	version   uint64
	more      chan struct{} // closed when version changes
	pending   []*pending    // oldest first
	grants    []grant
	waiting   int // front ends waiting for a change
	lastHeard time.Time

	verifying sync.Mutex // one verification at a time
}

var (
	_ agent.Approver         = (*Broker)(nil)
	_ agent.ApprovalListener = (*Broker)(nil)
)

type pending struct {
	req   agent.ApprovalRequest
	key   string // grantKey, or "" when it is not to be remembered
	timer *time.Timer
	done  chan error
}

type grant struct {
	agent.Grant
	key string
}

// New returns a Broker for o.
func New(o Options) *Broker {
	if o.Timeout <= 0 {
		o.Timeout = defaultTimeout
	}
	// The version starts where no earlier run of the agent can have got to, so
	// that a front end that outlived it is told of the change.
	return &Broker{o: o, version: uint64(time.Now().UnixNano()), more: make(chan struct{})}
}

// changed wakes those waiting for a change. The caller holds b.mu.
func (b *Broker) changed() {
	b.version++
	close(b.more)
	b.more = make(chan struct{})
	if b.o.Changed != nil {
		b.o.Changed()
	}
}

// Approve implements [agent.Approver].
func (b *Broker) Approve(r agent.SignRequest) error {
	r.Touch = r.Touch && b.o.SkipTouch
	d := Decide(b.o.Mode, r)
	switch {
	case d == Allow:
		return nil
	case d == Deny:
		return ErrForwarding
	case !r.Held:
		return ErrNotHeld
	}
	if r.Client.Via != agent.ViaWSL && r.Client.PID != 0 {
		r.Client = r.Client.WithParents()
	}
	key := ""
	if d == Ask {
		key = grantKey(r.Client)
	}

	b.mu.Lock()
	if key != "" && b.granted(key, r) {
		b.mu.Unlock()
		return nil
	}
	if b.waiting == 0 && time.Since(b.lastHeard) > listenerGrace {
		b.mu.Unlock()
		if b.o.Headless == HeadlessAllow && mayRunHeadless(r) {
			return nil
		}
		return ErrHeadless
	}
	if len(b.pending) >= maxPending {
		b.mu.Unlock()
		return ErrTooMany
	}
	p := &pending{
		key:  key,
		done: make(chan error, 1),
		req: agent.ApprovalRequest{
			ID: newID(), Client: r.Client, KeyFP: r.KeyFP, KeyComment: r.KeyComment, Host: r.Host, HostName: r.HostName,
			Cacheable: key != "", Expires: time.Now().Add(b.o.Timeout),
		},
	}
	p.timer = time.AfterFunc(b.o.Timeout, func() { b.expire(p) })
	b.pending = append(b.pending, p)
	b.changed()
	b.mu.Unlock()
	return <-p.done
}

// expire refuses p, unless the user has allowed it and is being verified.
func (b *Broker) expire(p *pending) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !p.req.Verifying {
		b.resolve(p, ErrTimeout)
	}
}

// resolve lets p's request go on with err, if it still waits, and reports
// whether it did. The caller holds b.mu.
func (b *Broker) resolve(p *pending, err error) bool {
	for i := range b.pending {
		if b.pending[i] == p {
			b.pending = append(b.pending[:i:i], b.pending[i+1:]...)
			p.timer.Stop()
			p.done <- err
			b.changed()
			return true
		}
	}
	return false
}

func (b *Broker) find(id string) *pending {
	for _, p := range b.pending {
		if p.req.ID == id {
			return p
		}
	}
	return nil
}

// Answer implements [agent.Approver].
func (b *Broker) Answer(a agent.ApprovalAnswer) error {
	if a.Scope == "" {
		a.Scope = b.o.Remember
	}
	if !ValidScope(a.Scope) {
		return agent.ErrBadRequest
	}
	b.mu.Lock()
	p := b.find(a.ID)
	if p == nil {
		b.mu.Unlock()
		return agent.ErrIdentityNotFound
	}
	if !a.Allow {
		b.resolve(p, ErrDenied)
		b.mu.Unlock()
		return nil
	}
	if b.o.Method == MethodHello {
		if p.req.Verifying {
			b.mu.Unlock()
			return agent.ErrBadRequest
		}
		p.req.Verifying = true
		b.changed()
		message := verifyMessage(p.req)
		b.mu.Unlock()
		err := b.verify(message)
		b.mu.Lock()
		if err != nil {
			b.resolve(p, fmt.Errorf("%w: %w", ErrUnverified, err))
			b.mu.Unlock()
			return agent.ErrRefused
		}
	}
	defer b.mu.Unlock()
	// Not if it was denied, or the agent locked, in the meantime.
	if !b.resolve(p, nil) {
		return agent.ErrIdentityNotFound
	}
	if p.key != "" && a.Scope != agent.ScopeOnce {
		b.remember(p, a)
	}
	return nil
}

func (b *Broker) verify(message string) error {
	if b.o.Verify == nil {
		return errors.New("there is no way to")
	}
	b.verifying.Lock()
	defer b.verifying.Unlock()
	return b.o.Verify(message)
}

// remember adds the grant a makes of p, and lets go those it covers that wait
// too. The caller holds b.mu.
func (b *Broker) remember(p *pending, a agent.ApprovalAnswer) {
	g := grant{key: p.key, Grant: agent.Grant{
		ID: newID(), Client: p.req.Client, KeyFP: p.req.KeyFP, KeyComment: p.req.KeyComment,
		AllApps: a.AllApps && p.req.Via != agent.ViaForwarded,
	}}
	if d := scopes[a.Scope]; d > 0 {
		g.Expires = time.Now().Add(d)
	}
	b.grants = append(b.grants, g)
	for _, other := range append([]*pending(nil), b.pending...) {
		if other.key != "" && !other.req.Verifying && g.covers(other.key, other.req.Client, other.req.KeyFP) {
			b.resolve(other, nil)
		}
	}
}

func (g grant) covers(key string, c agent.Client, fp string) bool {
	if g.KeyFP != fp {
		return false
	}
	return g.key == key || (g.AllApps && c.Via != agent.ViaForwarded)
}

// granted reports whether a grant covers r. The caller holds b.mu.
func (b *Broker) granted(key string, r agent.SignRequest) bool {
	b.dropExpired()
	for _, g := range b.grants {
		if g.covers(key, r.Client, r.KeyFP) {
			return true
		}
	}
	return false
}

func (b *Broker) dropExpired() {
	now, kept := time.Now(), b.grants[:0]
	for _, g := range b.grants {
		if g.Expires.IsZero() || now.Before(g.Expires) {
			kept = append(kept, g)
		}
	}
	b.grants = kept
}

// Locked implements [agent.Approver].
func (b *Broker) Locked() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.grants = nil
	for _, p := range append([]*pending(nil), b.pending...) {
		b.resolve(p, ErrLocked)
	}
}

// Listen implements [agent.ApprovalListener].
func (b *Broker) Listen() (done func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.waiting++
	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.waiting--
		b.lastHeard = time.Now()
	}
}

// Pending implements [agent.Approver].
func (b *Broker) Pending(since uint64, wait time.Duration) agent.ApprovalState {
	b.mu.Lock()
	defer b.mu.Unlock()
	if wait > 0 {
		b.waiting++
		timer := time.NewTimer(wait)
		defer timer.Stop()
	wait:
		for b.version == since {
			more := b.more
			b.mu.Unlock()
			select {
			case <-more:
				b.mu.Lock()
			case <-timer.C:
				b.mu.Lock()
				break wait
			}
		}
		b.waiting--
		b.lastHeard = time.Now()
	}
	s := agent.ApprovalState{Version: b.version, Mode: b.o.Mode, Method: b.o.Method, Remember: b.o.Remember, Pending: []agent.ApprovalRequest{}}
	for _, p := range b.pending {
		s.Pending = append(s.Pending, p.req)
	}
	return s
}

// Grants implements [agent.Approver].
func (b *Broker) Grants() []agent.Grant {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.dropExpired()
	out := []agent.Grant{}
	for _, g := range b.grants {
		out = append(out, g.Grant)
	}
	return out
}

// Revoke implements [agent.Approver].
func (b *Broker) Revoke(id string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if id == "" {
		b.grants = nil
		return true
	}
	for i, g := range b.grants {
		if g.ID == id {
			b.grants = append(b.grants[:i:i], b.grants[i+1:]...)
			return true
		}
	}
	return false
}

// grantKey is what c must be again for a grant to it to hold, or "" when too
// little is known of it to tell. It takes in the programs that started it: the
// client is nearly always ssh, which anything can run. A program here is also
// held to its file's size and time, so that one replaced is asked about again.
func grantKey(c agent.Client) string {
	if c.Exe == "" || (c.Via == agent.ViaForwarded && c.Remote == "") {
		return ""
	}
	// A file name alone is all there is of a program on this machine that could
	// not be opened (see transport.PeerProcess), and anything can have it.
	if c.Via != agent.ViaWSL && c.Via != agent.ViaForwarded && !strings.ContainsAny(c.Exe, `/\`) {
		return ""
	}
	parts := []string{c.Via, c.Remote, c.User, c.Exe, c.Parents}
	if c.Via != agent.ViaWSL {
		for _, exe := range append([]string{c.Exe}, strings.Split(c.Parents, "\n")...) {
			if fi, err := os.Stat(exe); err == nil {
				parts = append(parts, fmt.Sprint(fi.Size(), fi.ModTime().UnixNano()))
			}
		}
	}
	return strings.Join(parts, "\x00")
}

func verifyMessage(r agent.ApprovalRequest) string {
	return "Let " + Program(r.Client) + " use the SSH key " + KeyName(r.KeyComment, r.KeyFP) + "?"
}

func newID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
