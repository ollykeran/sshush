package agent

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	ssh "golang.org/x/crypto/ssh"
)

// Values of [KeyPolicy.Forward].
const (
	ForwardAllow = "allow"
	ForwardDeny  = "deny"
	ForwardAsk   = "ask"
)

// How long an approval lasts, for [ApprovalAnswer.Scope].
const (
	ScopeOnce      = "once"
	Scope15m       = "15m"
	Scope1h        = "1h"
	ScopeUntilLock = "until-lock"
)

// KeyPolicy says what must be asked before one key is used, over and above
// what [approval] in config says of them all.
type KeyPolicy struct {
	// Confirm asks before every use, as ssh-add -c does.
	Confirm bool `json:"confirm,omitempty"`
	// Forward is what becomes of requests over a forwarded connection: a
	// Forward constant, or "" to treat them as any other.
	Forward string `json:"forward,omitempty"`
	// Hosts, when there are any, are the fingerprints of the host keys of the
	// only hosts the key may sign in to over a forwarded connection.
	Hosts []string `json:"hosts,omitempty"`
}

// IsZero reports whether p asks for nothing.
func (p KeyPolicy) IsZero() bool { return !p.Confirm && p.Forward == "" && len(p.Hosts) == 0 }

// Valid reports whether p's values are ones there are.
func (p KeyPolicy) Valid() bool {
	return slices.Contains([]string{"", ForwardAllow, ForwardDeny, ForwardAsk}, p.Forward) && len(p.Hosts) <= 64
}

// KeyPolicer is implemented by agents that keep a [KeyPolicy] for their keys.
type KeyPolicer interface {
	// KeyPolicy is the policy of the key fp, locked or not.
	KeyPolicy(fp string) KeyPolicy
	// KeyPolicies is every policy that asks for something, by fingerprint.
	// It fails while the agent is locked.
	KeyPolicies() (map[string]KeyPolicy, error)
	SetKeyPolicy(fp string, p KeyPolicy) error
}

// SignRequest is a request to sign, put to an [Approver].
type SignRequest struct {
	Client     Client
	KeyFP      string
	KeyComment string
	// Host is the fingerprint of the host key of the server being signed in
	// to, when the server's own signature says so, else "".
	Host string
	// HostName is what known_hosts calls it, if anything.
	HostName string
	Policy   KeyPolicy
	// Held reports that the agent lists the key: nobody is asked about one
	// that it does not.
	Held bool
	// Touch reports that the key is in a security key, which signs only when
	// it is touched.
	Touch bool
}

// Approver decides whether requests to sign go ahead; see package approval.
// Implementations are safe for concurrent use.
type Approver interface {
	// Approve returns nil when r may go ahead, waiting for the user if need be.
	Approve(r SignRequest) error
	// Locked is called when the agent was locked: what was granted until then
	// is forgotten and whoever waits is refused.
	Locked()
	// Pending answers [OpApprovals]: the state once it is another than since.
	Pending(since uint64, wait time.Duration) ApprovalState
	// Answer answers a pending request.
	Answer(a ApprovalAnswer) error
	Grants() []Grant
	// Revoke takes back the grant with this ID, or all of them for "". It
	// reports whether there was one; "" always works.
	Revoke(id string) bool
}

// ApprovalRequest is a request to sign that waits for the user.
type ApprovalRequest struct {
	ID string `json:"id"`
	Client
	KeyFP      string `json:"key"`
	KeyComment string `json:"comment,omitempty"`
	Host       string `json:"host,omitempty"`
	HostName   string `json:"host_name,omitempty"`
	// Cacheable reports that the answer may be remembered; one that is not
	// is for this use alone, whatever the answer says.
	Cacheable bool      `json:"cacheable"`
	Expires   time.Time `json:"expires"`
	// Verifying reports that it was allowed, and the agent is now making sure
	// of the user.
	Verifying bool `json:"verifying,omitempty"`
}

// ApprovalState answers an [OpApprovals] request.
type ApprovalState struct {
	Version  uint64            `json:"version"`
	Mode     string            `json:"mode"`
	Method   string            `json:"method"`
	Remember string            `json:"remember"` // scope of an answer that gives none
	Pending  []ApprovalRequest `json:"pending"`
}

// ApprovalAnswer is the user's answer to a pending request.
type ApprovalAnswer struct {
	ID    string `json:"id"`
	Allow bool   `json:"allow"`
	Scope string `json:"scope,omitempty"` // a Scope constant, or "" for the default
	// AllApps has the answer hold for every program on this machine, when it
	// is remembered.
	AllApps bool `json:"all_apps,omitempty"`
}

// Grant is an approval that is remembered.
type Grant struct {
	ID string `json:"id"`
	Client
	AllApps    bool      `json:"all_apps,omitempty"`
	KeyFP      string    `json:"key"`
	KeyComment string    `json:"comment,omitempty"`
	Expires    time.Time `json:"expires"` // zero for until the agent is locked
}

// errNeedsApproval is why a key that must be asked about is not used by an
// agent that has nobody to ask.
var errNeedsApproval = errors.New("agent: the key needs approval, and this agent cannot ask for it")

// keyPolicyMessage carries a [KeyPolicy] in an [OpSetKeyPolicy] request.
type keyPolicyMessage struct {
	Key    string    `json:"key"`
	Policy KeyPolicy `json:"policy"`
}

// Approvals asks the agent for the requests to sign that wait for the user,
// waiting up to wait for them to be another than at version since. Asking with
// a wait is what makes a program one that listens: while none does, the agent
// parks no request. An agent that asks for no approval ever reports
// [ErrOpUnknown] or [ErrOpUnsupported].
func (s *Session) Approvals(since uint64, wait time.Duration) (ApprovalState, error) {
	var state ApprovalState
	err := s.jsonOp(OpApprovals, encodeEventsRequest(since, min(wait, MaxEventWait)), &state)
	return state, err
}

// Approve answers a pending request. One that is no longer pending reports
// [ErrIdentityNotFound]; [ErrRefused] means that the user could not be
// verified, so that it was denied after all.
func (s *Session) Approve(a ApprovalAnswer) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	_, err = s.Op(OpApprove, b)
	return err
}

// Grants lists the approvals the agent remembers.
func (s *Session) Grants() ([]Grant, error) {
	var grants []Grant
	err := s.jsonOp(OpGrants, nil, &grants)
	return grants, err
}

// RevokeGrants takes back the grant with this ID, or with "" all of them.
func (s *Session) RevokeGrants(id string) error {
	_, err := s.Op(OpRevokeGrants, []byte(id))
	return err
}

// KeyPolicies returns the policies of the agent's keys, by fingerprint. Keys
// with none are left out.
func (s *Session) KeyPolicies() (map[string]KeyPolicy, error) {
	var policies map[string]KeyPolicy
	err := s.jsonOp(OpKeyPolicies, nil, &policies)
	return policies, err
}

// SetKeyPolicy changes the policy of the key with this fingerprint.
func (s *Session) SetKeyPolicy(fingerprint string, p KeyPolicy) error {
	b, err := json.Marshal(keyPolicyMessage{fingerprint, p})
	if err != nil {
		return err
	}
	_, err = s.Op(OpSetKeyPolicy, b)
	return err
}

func (s *Session) jsonOp(op byte, payload []byte, into any) error {
	data, err := s.Op(op, payload)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, into); err != nil {
		return fmt.Errorf("agent: op %d: %w", op, err)
	}
	return nil
}

// approvalOp answers the operations about approval, and about a key's
// constraints, certificates and hosts. handled is false for any
// other, and where there is nothing here to answer them.
func (a *loggingAgent) approvalOp(start time.Time, op byte, payload []byte) (resp []byte, handled bool) {
	policer, _ := a.inner.(KeyPolicer)
	keeper, _ := a.inner.(DestinationKeeper)
	certs, _ := a.inner.(CertificateSetter)
	hosts, _ := a.inner.(HostKeeper)
	var e Event // what only asks is not recorded: front ends ask all the time
	switch op {
	case OpApprovals, OpGrants:
		handled = a.approver != nil
	case OpApprove, OpRevokeGrants:
		handled = a.approver != nil
		e.Op = EventApproval
	case OpKeyPolicies:
		handled = policer != nil
	case OpSetKeyPolicy:
		handled = policer != nil
		e.Op = EventKeyPolicy
	case OpKeyConstraints:
		handled = keeper != nil
	case OpPersistConstraints:
		handled = keeper != nil
		e = Event{Op: EventExtension, Detail: opNames[op]}
	case OpSetCertificate:
		handled = certs != nil
		e = Event{Op: EventExtension, Detail: opNames[op]}
	case OpKeyHosts:
		handled = hosts != nil || a.rules != nil
	case OpKeyMeta:
		handled = a.metaKeeper() != nil
	case OpEditKeyMeta:
		handled = a.metaKeeper() != nil
		e = Event{Op: EventExtension, Detail: opNames[op]}
	case OpSetKeyHosts:
		handled = hosts != nil
		e = Event{Op: EventExtension, Detail: opNames[op]}
	}
	if !handled {
		return nil, false
	}
	var data []byte
	var err error
	switch op {
	case OpKeyConstraints, OpPersistConstraints, OpSetCertificate:
		data, err = a.doKeyOp(op, payload, keeper, certs, &e)
	case OpKeyHosts, OpSetKeyHosts:
		data, err = a.doHostsOp(op, payload, &e)
	case OpKeyMeta, OpEditKeyMeta:
		data, err = a.doMetaOp(op, payload, &e)
	default:
		data, err = a.doApprovalOp(op, payload, policer, &e)
	}
	if e.Op != "" {
		a.record(start, e, err)
	}
	status := StatusInternal
	switch {
	case err == nil:
		return EncodeOpResponse(StatusOK, data), true
	case errors.Is(err, ErrRefused):
		status = StatusRefused
	case errors.Is(err, ErrIdentityNotFound):
		status = StatusNotFound
	case errors.Is(err, ErrBadRequest):
		status = StatusBadRequest
	case errors.Is(err, ErrVaultLocked):
		status = StatusLocked
	case errors.Is(err, ErrOtherVault):
		status = StatusOtherVault
	case errors.Is(err, ErrOpUnknown):
		status = StatusUnsupportedOp
	}
	return EncodeOpResponse(status, nil), true
}

// doKeyOp does op, about a key's constraints or certificates, for those
// [OpEvents] is for, and fills in e.
func (a *loggingAgent) doKeyOp(op byte, payload []byte, keeper DestinationKeeper, certs CertificateSetter, e *Event) ([]byte, error) {
	if !a.frontEnd() {
		return nil, ErrRefused
	}
	switch op {
	case OpSetCertificate:
		return nil, setCertificate(certs, payload, e)
	case OpPersistConstraints:
		fp := string(payload)
		if keeper.Destinations(fp) == nil {
			return nil, ErrIdentityNotFound
		}
		e.KeyFP = fp // not before it is known to be one
		return nil, keeper.PersistDestinations(fp)
	default:
		all, err := keeper.AllDestinations()
		if err != nil {
			return nil, err
		}
		out := map[string][]string{}
		for fp, d := range all {
			out[fp] = d.Lines()
		}
		return json.Marshal(out)
	}
}

// doApprovalOp does op for those [OpEvents] is for, and fills in e.
func (a *loggingAgent) doApprovalOp(op byte, payload []byte, policer KeyPolicer, e *Event) ([]byte, error) {
	if !a.frontEnd() {
		return nil, ErrRefused
	}
	switch op {
	case OpApprovals:
		since, wait, err := decodeEventsRequest(payload)
		if err != nil {
			return nil, ErrBadRequest
		}
		return json.Marshal(a.approver.Pending(since, wait))
	case OpGrants:
		return json.Marshal(a.approver.Grants())
	case OpApprove:
		var answer ApprovalAnswer
		if json.Unmarshal(payload, &answer) != nil {
			return nil, ErrBadRequest
		}
		e.Detail = "deny"
		if answer.Allow {
			e.Detail = "allow"
		}
		return nil, a.approver.Answer(answer)
	case OpRevokeGrants:
		e.Detail = "revoke"
		if !a.approver.Revoke(string(payload)) {
			return nil, ErrIdentityNotFound
		}
		return nil, nil
	case OpKeyPolicies:
		policies, err := policer.KeyPolicies()
		if err != nil {
			return nil, err
		}
		return json.Marshal(policies)
	default:
		var m keyPolicyMessage
		if json.Unmarshal(payload, &m) != nil || m.Key == "" || !m.Policy.Valid() {
			return nil, ErrBadRequest
		}
		e.KeyFP, e.Detail = m.Key, "confirm=never"
		if m.Policy.Confirm {
			e.Detail = "confirm=always"
		}
		if m.Policy.Forward != "" {
			e.Detail += " forward=" + m.Policy.Forward
		}
		return nil, policer.SetKeyPolicy(m.Key, m.Policy)
	}
}

// approve asks the approver about signing data with key. With none, only what
// nobody needs to be asked about goes ahead.
func (a *loggingAgent) approve(key ssh.PublicKey, data []byte) error {
	r := SignRequest{Client: a.client, KeyFP: KeyFingerprint(key)}
	if p, ok := a.inner.(KeyPolicer); ok {
		r.Policy = p.KeyPolicy(r.KeyFP)
	}
	if a.approver == nil {
		forwarded := a.client.Via == ViaForwarded
		if r.Policy.Confirm || forwarded && (len(r.Policy.Hosts) > 0 || r.Policy.Forward == ForwardDeny || r.Policy.Forward == ForwardAsk) {
			return errNeedsApproval
		}
		return nil
	}
	if info, ok := a.hardware(r.KeyFP); ok {
		r.Touch = info.Touch
	}
	r.Host, r.HostName = a.boundHost(data)
	if keys, err := a.inner.List(); err == nil {
		for _, k := range a.withCards(keys) {
			if KeyFingerprint(k) == r.KeyFP {
				r.Held, r.KeyComment = true, k.Comment
				break
			}
		}
	}
	return a.approver.Approve(r)
}

// signedSession is the session ID that data starts with when it is what a
// client signs to sign in to a server, else nil.
func signedSession(data []byte) []byte {
	const userauthRequest = 50
	if len(data) < 4 {
		return nil
	}
	n := uint64(binary.BigEndian.Uint32(data))
	if n == 0 || uint64(len(data)) <= 4+n || data[4+n] != userauthRequest {
		return nil
	}
	return data[4 : 4+n]
}
