package agent

import (
	"bytes"
	"errors"

	"github.com/ollykeran/sshush/internal/knownhosts"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// ExtensionSessionBind is how OpenSSH (8.9 and later) tells an agent which
// host a connection is for, and whether it is being forwarded there.
const ExtensionSessionBind = "session-bind@openssh.com"

// maxBound is OpenSSH's AGENT_MAX_SESSION_IDS.
const maxBound = 16

var (
	errBind        = errors.New("agent: session-bind refused")
	errDestination = errors.New("agent: the key's destination constraints do not allow this")
)

// boundSession is one SSH session a connection goes through, as session-bind
// gave it and the host's signature confirmed.
type boundSession struct {
	key       ssh.PublicKey
	id        []byte
	forwarded bool
}

// bindings is what session-bind said about a connection: the hosts it goes
// through, this machine's end first.
type bindings struct {
	tried bool // even if it was refused
	hops  []boundSession
}

// add records s. Once a session is bound to sign in with, nothing more can be.
func (b *bindings) add(s boundSession) error {
	if len(b.hops) >= maxBound {
		return errBind
	}
	for _, h := range b.hops {
		if !h.forwarded || bytes.Equal(h.id, s.id) {
			return errBind
		}
	}
	b.hops = append(b.hops, s)
	return nil
}

// permits reports whether d lets the connection use a key, following
// ssh-agent's identity_permitted. user is "" for listing it, else who it is
// used to sign in as.
func (b *bindings) permits(d *Destinations, user string) bool {
	if len(b.hops) == 0 {
		return !b.tried // used here, not through any host
	}
	var from ssh.PublicKey
	for i, h := range b.hops {
		u := ""
		if i == len(b.hops)-1 {
			u = user
			if h.forwarded && user != "" {
				return false // signing in over a hop that is only forwarded through
			}
		} else if !h.forwarded {
			return false
		}
		if !d.allows(from, h.key, u) {
			return false
		}
		from = h.key
	}
	// Not listed to a host it may sign in to but not be used beyond.
	if b.hops[len(b.hops)-1].forwarded && user == "" {
		return d.allows(from, nil, "")
	}
	return true
}

// permitsSign reports whether d lets the connection sign data with key: only
// to sign in, and only to the host bound last.
func (b *bindings) permitsSign(d *Destinations, key ssh.PublicKey, data []byte) bool {
	if len(b.hops) == 0 {
		return false
	}
	req, ok := parseUserauth(data, key)
	if !ok || !b.permits(d, req.user) {
		return false
	}
	last := b.hops[len(b.hops)-1]
	if !bytes.Equal(req.session, last.id) {
		return false
	}
	if req.hostKey == nil {
		// Through another host, the request must itself say which it is for.
		return len(b.hops) == 1
	}
	return bytes.Equal(req.hostKey, last.key.Marshal())
}

// userauth is what a client signs to sign in to a server.
type userauth struct {
	session []byte
	user    string
	hostKey []byte // nil when the method does not say
}

// parseUserauth parses data as a request to sign in with key.
func parseUserauth(data []byte, key ssh.PublicKey) (userauth, bool) {
	var m struct {
		Session               []byte
		Type                  byte
		User, Service, Method string
		Signed                byte
		Algorithm             string
		Key                   []byte
		Rest                  []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(data, &m) != nil || len(m.Session) == 0 || m.Type != 50 || m.User == "" ||
		m.Service != "ssh-connection" || m.Signed != 1 || !bytes.Equal(m.Key, key.Marshal()) {
		return userauth{}, false
	}
	req := userauth{session: m.Session, user: m.User}
	switch m.Method {
	case "publickey":
		return req, len(m.Rest) == 0
	case "publickey-hostbound-v00@openssh.com":
		var h struct{ Key []byte }
		if ssh.Unmarshal(m.Rest, &h) != nil || len(h.Key) == 0 {
			return userauth{}, false
		}
		req.hostKey = h.Key
		return req, true
	}
	return userauth{}, false
}

// hostName names a host by its key, for people.
var hostName = knownhosts.Name

// bind notes what a session-bind says. That the connection is forwarded is
// taken at its word, as it only takes rights away, and is never taken back.
// The host is noted only when the host's own signature says so.
func (a *loggingAgent) bind(contents []byte) error {
	a.bound.tried = true
	var b struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}
	if err := ssh.Unmarshal(contents, &b); err != nil {
		return errBind
	}
	if b.Forwarding {
		a.client.Via, a.client.Remote = ViaForwarded, ""
	}
	key, err := ssh.ParsePublicKey(b.HostKey)
	if err != nil {
		return errBind
	}
	var sig ssh.Signature
	if len(b.SessionID) == 0 || ssh.Unmarshal(b.Signature, &sig) != nil || key.Verify(b.SessionID, &sig) != nil {
		return errBind
	}
	if b.Forwarding {
		a.client.Remote = KeyFingerprint(key)
	}
	if err := a.bound.add(boundSession{key, b.SessionID, b.Forwarding}); err != nil {
		return err
	}
	a.host, a.hostName = KeyFingerprint(key), hostName(key)
	return nil
}

// boundHost is the host whose session data signs in to, when there is one.
func (a *loggingAgent) boundHost(data []byte) (fp, name string) {
	id := signedSession(data)
	for _, h := range a.bound.hops {
		if len(id) > 0 && bytes.Equal(h.id, id) {
			return KeyFingerprint(h.key), hostName(h.key)
		}
	}
	return "", ""
}

// destinations is what the key fp is constrained to.
func (a *loggingAgent) destinations(fp string) *Destinations {
	if k, ok := a.inner.(DestinationKeeper); ok {
		return k.Destinations(fp)
	}
	return nil
}

// permitted is keys less those their constraints keep from this connection.
func (a *loggingAgent) permitted(keys []*sshagent.Key) []*sshagent.Key {
	if _, ok := a.inner.(DestinationKeeper); !ok {
		return keys
	}
	out := make([]*sshagent.Key, 0, len(keys))
	for _, k := range keys {
		if d := a.destinations(KeyFingerprint(k)); d == nil || a.bound.permits(d, "") {
			out = append(out, k)
		}
	}
	return out
}

// hidesKeys reports whether there may be a key this connection may not see, so
// that no other listing can be given it.
func (a *loggingAgent) hidesKeys() bool {
	keeper, ok := a.inner.(DestinationKeeper)
	if !ok || !a.bound.tried {
		return false
	}
	all, err := keeper.AllDestinations()
	return err == nil && len(all) > 0
}
