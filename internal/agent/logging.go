package agent

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

	"github.com/ollykeran/sshush/internal/version"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// extensionSessionBind is how OpenSSH (8.9 and later) tells an agent which
// host a connection is for, and whether it is being forwarded there.
const extensionSessionBind = "session-bind@openssh.com"

// OpDescriber is implemented by agents that can say which key an
// [ExtensionOp] request is about.
type OpDescriber interface {
	DescribeOp(op byte, payload []byte) (fingerprint, comment string)
}

// opNames names the operations that are recorded as extension events.
var opNames = map[byte]string{
	OpVaultLocked:      "vault-locked",
	OpSetAutoload:      "set-autoload",
	OpSetComment:       "set-comment",
	OpListIdentities:   "list-identities",
	OpChangePassphrase: "change-passphrase",
	OpSetRecovery:      "set-recovery",
	OpPendingKeys:      "pending-keys",
	OpRescanPending:    "rescan-pending",
	OpWrapMasterKey:    "wrap-master-key",
}

// loggingAgent records every request made of the agent inside it. There is
// one for each connection; [sshagent.ServeAgent] makes its calls one at a
// time, so its own state needs no lock.
type loggingAgent struct {
	inner  sshagent.ExtendedAgent
	client Client
	sink   EventSink
	host   string // what session-bind last bound the connection to
	asked  bool   // a request has been made

	approver    Approver // nil for nobody to ask
	hostSession []byte   // the session host was bound for

	locker LockPolicer // nil for an agent that never locks by itself
}

// ClientOption changes how a connection is served.
type ClientOption func(*loggingAgent)

// WithApprover has a asked before anything is signed. Without it, a key whose
// [KeyPolicy] says to ask is not used at all.
func WithApprover(a Approver) ClientOption {
	return func(l *loggingAgent) { l.approver = a }
}

func newLoggingAgent(ext sshagent.ExtendedAgent, c Client, sink EventSink, opts []ClientOption) *loggingAgent {
	a := &loggingAgent{inner: ext, client: c, sink: sink}
	for _, o := range opts {
		o(a)
	}
	return a
}

// WithClient returns ext for use on one connection, from c: what is asked of
// it is recorded in sink, and [OpEvents] answered from there.
func WithClient(ext sshagent.ExtendedAgent, c Client, sink EventSink, opts ...ClientOption) sshagent.ExtendedAgent {
	return newLoggingAgent(ext, c, sink, opts)
}

// ServeClient serves ext on conn, whose far end is c, until it closes, then
// closes it. A nil sink records nothing.
func ServeClient(ext sshagent.ExtendedAgent, conn net.Conn, c Client, sink EventSink, opts ...ClientOption) {
	defer conn.Close()
	a := newLoggingAgent(ext, c, sink, opts)
	start := time.Now()
	a.record(start, Event{Op: EventOpen, Level: LevelDebug}, nil)
	err := sshagent.ServeAgent(a, conn)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	a.record(time.Now(), Event{Op: EventClose, Level: LevelDebug}, err)
}

// record completes e, of a request begun at start, and hands it to the sink.
func (a *loggingAgent) record(start time.Time, e Event, err error) {
	if a.sink == nil {
		return
	}
	if e.Level != LevelInfo && a.client.isTray() {
		// It asks every few seconds, which would push everything else out.
		return
	}
	e.Time, e.Duration = start, time.Since(start)
	e.Client, e.Host, e.Result = a.client, a.host, ResultOK
	if err != nil {
		e.Result, e.Err = ResultFailed, err.Error()
	}
	if e.KeyFP != "" && e.KeyComment == "" {
		e.KeyComment = a.comment(e.KeyFP)
	}
	a.sink.Record(e)
}

// comment is the comment of the key fp, or "" when it has none, or the agent
// does not hold it or is locked.
func (a *loggingAgent) comment(fp string) string {
	keys, err := a.inner.List()
	if err != nil {
		return ""
	}
	for _, k := range keys {
		if ssh.FingerprintSHA256(k) == fp {
			return k.Comment
		}
	}
	return ""
}

func (a *loggingAgent) List() ([]*sshagent.Key, error) {
	a.asked = true
	start := time.Now()
	keys, err := a.inner.List()
	a.record(start, Event{Op: EventList, Level: LevelList}, err)
	return keys, err
}

func (a *loggingAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *loggingAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	a.asked = true
	start := time.Now()
	err := a.approve(key, data)
	var sig *ssh.Signature
	if err == nil {
		sig, err = a.inner.SignWithFlags(key, data, flags)
	}
	a.record(start, Event{Op: EventSign, KeyFP: ssh.FingerprintSHA256(key), Flags: uint32(flags)}, err)
	return sig, err
}

func (a *loggingAgent) Add(key sshagent.AddedKey) error {
	a.asked = true
	start := time.Now()
	e := Event{Op: EventAdd, KeyComment: key.Comment}
	if signer, err := ssh.NewSignerFromKey(key.PrivateKey); err == nil {
		e.KeyFP = ssh.FingerprintSHA256(signer.PublicKey())
	}
	err := a.inner.Add(key)
	a.record(start, e, err)
	return err
}

func (a *loggingAgent) Remove(key ssh.PublicKey) error {
	a.asked = true
	start := time.Now()
	fp := ssh.FingerprintSHA256(key)
	comment := a.comment(fp) // the agent cannot say once the key is gone
	err := a.inner.Remove(key)
	a.record(start, Event{Op: EventRemove, KeyFP: fp, KeyComment: comment}, err)
	return err
}

func (a *loggingAgent) RemoveAll() error {
	a.asked = true
	start := time.Now()
	err := a.inner.RemoveAll()
	a.record(start, Event{Op: EventRemoveAll}, err)
	return err
}

func (a *loggingAgent) Lock(passphrase []byte) error {
	a.asked = true
	start := time.Now()
	err := a.inner.Lock(passphrase)
	a.locked(err)
	a.record(start, Event{Op: EventLock}, err)
	return err
}

func (a *loggingAgent) Unlock(passphrase []byte) error {
	a.asked = true
	start := time.Now()
	err := a.inner.Unlock(passphrase)
	a.record(start, Event{Op: EventUnlock}, err)
	return err
}

// Signers is not reachable over the protocol.
func (a *loggingAgent) Signers() ([]ssh.Signer, error) { return a.inner.Signers() }

func (a *loggingAgent) Extension(extensionType string, contents []byte) ([]byte, error) {
	first := !a.asked
	a.asked = true
	start := time.Now()
	if extensionType != ExtensionOp {
		if extensionType == extensionSessionBind {
			a.bind(contents)
		}
		resp, err := a.inner.Extension(extensionType, contents)
		a.record(start, Event{Op: EventExtension, Detail: extensionType, Level: LevelDebug}, err)
		return resp, err
	}
	op, payload, err := DecodeOpRequest(contents)
	if err != nil {
		return a.inner.Extension(extensionType, contents)
	}
	if resp, ok := a.approvalOp(start, op, payload); ok {
		return resp, nil
	}
	switch {
	case op == OpLockPolicy && a.locker != nil:
		return a.lockPolicy(start, payload), nil
	case op == OpVersion:
		if !a.frontEnd() {
			return EncodeOpResponse(StatusRefused, nil), nil
		}
		return EncodeOpResponse(StatusOK, []byte(version.Version)), nil
	case op == OpClientInfo:
		return a.clientInfo(first, payload), nil
	case op == OpEvents && a.sink != nil:
		// Not recorded: at debug level a follower would be following itself.
		return a.events(payload), nil
	case op == OpSetLogLevel && a.sink != nil:
		return a.setLevel(start, string(payload)), nil
	}
	e := opEvent(op)
	if d, ok := a.inner.(OpDescriber); ok {
		e.KeyFP, e.KeyComment = d.DescribeOp(op, payload)
	}
	resp, err := a.inner.Extension(extensionType, contents)
	failure := err
	if err == nil {
		_, failure = DecodeOpResponse(resp)
	}
	if op == OpLock {
		a.locked(failure)
	}
	if errors.Is(err, sshagent.ErrExtensionUnsupported) {
		e.Level = LevelDebug // the client asks again the plain way
	}
	a.record(start, e, failure)
	return resp, err
}

// locked tells the approver that the agent was locked, if err says it was.
func (a *loggingAgent) locked(err error) {
	if err == nil && a.approver != nil {
		a.approver.Locked()
	}
}

// opEvent is the event for op.
func opEvent(op byte) Event {
	switch op {
	case OpLock:
		return Event{Op: EventLock}
	case OpUnlock, OpUnlockRecovery, OpUnlockWrapped:
		return Event{Op: EventUnlock}
	case OpAddKey:
		return Event{Op: EventAdd}
	case OpSessionLoad:
		return Event{Op: EventLoad}
	case OpSessionUnload:
		return Event{Op: EventUnload}
	}
	return Event{Op: EventExtension, Detail: opNames[op], Level: LevelDebug}
}

// clientInfo answers [OpClientInfo]: the client is really the one it names.
// That is believed only of sshush (the relay), only of one that connected to
// the agent's own pipe or socket, and only before anything else is asked, so
// that what is carried over the connection later cannot change it.
func (a *loggingAgent) clientInfo(first bool, payload []byte) []byte {
	own := a.client.Via == ViaPipe || a.client.Via == ViaUnix
	if !first || !own || !a.client.isSSHush() || len(payload) > MaxClientInfo {
		return EncodeOpResponse(StatusRefused, nil)
	}
	var c Client
	if err := json.Unmarshal(payload, &c); err != nil {
		return EncodeOpResponse(StatusBadRequest, nil)
	}
	if len(c.Parents) > maxParents {
		c.Parents = ""
	}
	c.Via = ViaWSL // the only thing a relay is for
	a.client = c
	return OKResponse()
}

// events answers [OpEvents], for sshush's own front ends only: what else can
// reach the agent, hosts it is forwarded to among them, has no business
// reading what was done with it. Pageant clients are refused too: one that
// waits would hold up every other.
func (a *loggingAgent) events(payload []byte) []byte {
	if !a.frontEnd() {
		return EncodeOpResponse(StatusRefused, nil)
	}
	since, wait, err := decodeEventsRequest(payload)
	if err != nil {
		return EncodeOpResponse(StatusBadRequest, nil)
	}
	data, err := json.Marshal(a.sink.Since(since, wait))
	if err != nil {
		return EncodeOpResponse(StatusInternal, nil)
	}
	return EncodeOpResponse(StatusOK, data)
}

// frontEnd reports whether the client is one of sshush's own, on this machine.
func (a *loggingAgent) frontEnd() bool {
	return a.client.Via != ViaForwarded && a.client.Via != ViaPageant && a.client.isSSHush()
}

// setLevel answers [OpSetLogLevel], for those [OpEvents] is for. One that is
// refused is recorded too: it was an attempt to change what is.
func (a *loggingAgent) setLevel(start time.Time, level string) []byte {
	if !a.frontEnd() {
		a.record(start, Event{Op: EventLogLevel}, ErrRefused)
		return EncodeOpResponse(StatusRefused, nil)
	}
	by := Event{Time: start, Op: EventLogLevel, Detail: level, Client: a.client, Host: a.host, Result: ResultOK}
	if !a.sink.SetLevel(level, by) {
		return EncodeOpResponse(StatusBadRequest, nil)
	}
	return OKResponse()
}

// bind notes what a session-bind says. That the connection is forwarded is
// taken at its word, as it only takes rights away, and is never taken back.
// The host is noted only when the host's own signature says so.
func (a *loggingAgent) bind(contents []byte) {
	var b struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}
	if err := ssh.Unmarshal(contents, &b); err != nil {
		return
	}
	if b.Forwarding {
		a.client.Via, a.client.Remote = ViaForwarded, ""
	}
	key, err := ssh.ParsePublicKey(b.HostKey)
	if err != nil {
		return
	}
	var sig ssh.Signature
	if ssh.Unmarshal(b.Signature, &sig) != nil || key.Verify(b.SessionID, &sig) != nil {
		return
	}
	a.host, a.hostSession = ssh.FingerprintSHA256(key), b.SessionID
	if b.Forwarding {
		a.client.Remote = a.host
	}
}
