package agent

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/ollykeran/sshush/internal/hw"
	"github.com/ollykeran/sshush/internal/openssh"
	"github.com/ollykeran/sshush/internal/securemem"
	"github.com/ollykeran/sshush/internal/transport"
	ssh "golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// Keys in hardware (see package hw) are added to an agent as any other, with a
// *hw.Key for the private key. Smartcards' keys are not added: they are there
// for as long as Windows knows them (see [WithCards]).

// HardwareKeeper is implemented by agents that hold keys in hardware.
type HardwareKeeper interface {
	// Hardware describes the key fp, if it is in hardware.
	Hardware(fp string) (hw.Info, bool)
	// Locked reports whether the agent is locked.
	Locked() bool
}

// hwKeyring is an agent that holds keys in hardware beside those of the one
// inside, which takes none. Like that one it lists a certificate as a key.
type hwKeyring struct {
	sshagent.ExtendedAgent

	mu   sync.Mutex
	keys []hwHeld
}

type hwHeld struct {
	signer  ssh.Signer // of the key, not the certificate
	raw     *hw.Key
	pub     ssh.PublicKey
	comment string
	expires time.Time
}

func newHWKeyring(inner sshagent.ExtendedAgent) *hwKeyring {
	return &hwKeyring{ExtendedAgent: inner}
}

// newKeyring is an empty keyring, which keeps keys sealed (see
// sealedKeyring).
func newKeyring() *hwKeyring {
	return newHWKeyring(newSealedKeyring())
}

// CopiesAddedKeys implements [KeyCopier]: a key in hardware is kept as it
// is, and is no secret; any other is the inner keyring's.
func (r *hwKeyring) CopiesAddedKeys() bool { return copiesAddedKeys(r.ExtendedAgent) }

func (r *hwKeyring) Add(key sshagent.AddedKey) error {
	raw, ok := key.PrivateKey.(*hw.Key)
	if !ok {
		return r.ExtendedAgent.Add(key)
	}
	if len(key.ConstraintExtensions) > 0 {
		return errors.New("agent: constraint not supported")
	}
	if err := hw.Available(raw.Kind); err != nil {
		return err
	}
	k := hwHeld{raw: raw, pub: raw.Public, comment: key.Comment}
	if key.Certificate != nil {
		k.pub = key.Certificate
	}
	if key.LifetimeSecs > 0 {
		k.expires = time.Now().Add(time.Duration(key.LifetimeSecs) * time.Second)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, old := range r.keys {
		if KeyFingerprint(old.pub) == KeyFingerprint(k.pub) {
			k.raw = k.raw.Keeping(old.raw)
		}
	}
	var err error
	if k.signer, err = hw.NewSigner(k.raw); err != nil {
		return err
	}
	blob := k.pub.Marshal()
	r.keys = slices.DeleteFunc(r.keys, func(o hwHeld) bool { return bytes.Equal(o.pub.Marshal(), blob) })
	r.keys = append(r.keys, k)
	return nil
}

// expire drops the keys whose lifetime is over. The caller holds r.mu.
func (r *hwKeyring) expire() {
	now := time.Now()
	r.keys = slices.DeleteFunc(r.keys, func(k hwHeld) bool { return !k.expires.IsZero() && now.After(k.expires) })
}

func (r *hwKeyring) List() ([]*sshagent.Key, error) {
	list, err := r.ExtendedAgent.List()
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expire()
	for _, k := range r.keys {
		list = append(list, &sshagent.Key{Format: k.pub.Type(), Blob: k.pub.Marshal(), Comment: k.comment})
	}
	return list, nil
}

// signer signs with the key pub, if it is here.
func (r *hwKeyring) signer(pub ssh.PublicKey) ssh.Signer {
	blob := pub.Marshal()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expire()
	for _, k := range r.keys {
		if bytes.Equal(k.pub.Marshal(), blob) {
			return k.signer
		}
	}
	return nil
}

func (r *hwKeyring) info(fp string) (hw.Info, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expire()
	for _, k := range r.keys {
		if KeyFingerprint(k.pub) == fp {
			return k.raw.Info(), true
		}
	}
	return hw.Info{}, false
}

func (r *hwKeyring) Remove(pub ssh.PublicKey) error {
	if r.signer(pub) == nil {
		return r.ExtendedAgent.Remove(pub)
	}
	blob := pub.Marshal()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys = slices.DeleteFunc(r.keys, func(k hwHeld) bool { return bytes.Equal(k.pub.Marshal(), blob) })
	return nil
}

func (r *hwKeyring) RemoveAll() error {
	r.mu.Lock()
	r.keys = nil
	r.mu.Unlock()
	return r.ExtendedAgent.RemoveAll()
}

func (r *hwKeyring) SignWithFlags(pub ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	if s := r.signer(pub); s != nil {
		return SignWithSigner(s, data, flags)
	}
	return r.ExtendedAgent.SignWithFlags(pub, data, flags)
}

func (r *hwKeyring) Sign(pub ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return r.SignWithFlags(pub, data, 0)
}

// SignWithSigner has s sign data as flags say, as an agent does.
func SignWithSigner(s ssh.Signer, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	algorithm := ""
	switch flags {
	case 0:
		return s.Sign(nil, data)
	case sshagent.SignatureFlagRsaSha256:
		algorithm = ssh.KeyAlgoRSASHA256
	case sshagent.SignatureFlagRsaSha512:
		algorithm = ssh.KeyAlgoRSASHA512
	default:
		return nil, fmt.Errorf("agent: unsupported signature flags: %d", flags)
	}
	as, ok := s.(ssh.AlgorithmSigner)
	if !ok {
		return nil, fmt.Errorf("agent: signature does not support non-default signature algorithm: %T", s)
	}
	return as.SignWithAlgorithm(nil, data, algorithm)
}

// Hardware implements [HardwareKeeper].
func (k *KDFLockedKeyring) Hardware(fp string) (hw.Info, bool) {
	if r, ok := k.inner.(*hwKeyring); ok {
		return r.info(fp)
	}
	return hw.Info{}, false
}

// Locked implements [HardwareKeeper].
func (k *KDFLockedKeyring) Locked() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.locked
}

// CardKey is a smartcard's key, with what to call it.
type CardKey = hw.CardKey

// WithCards has the connection offered the keys that list gives, beside the
// agent's own: those of the smartcards [[hardware]] in config names.
func WithCards(list func() []CardKey) ClientOption {
	return func(l *loggingAgent) { l.cards = list }
}

// cardKeys is the smartcards' keys, unless the agent is locked.
func (a *loggingAgent) cardKeys() []CardKey {
	if a.cards == nil {
		return nil
	}
	if k, ok := a.inner.(HardwareKeeper); !ok || k.Locked() {
		return nil
	}
	return a.cards()
}

// card is the smartcard's key that pub is, if the agent does not hold it
// itself.
func (a *loggingAgent) card(pub ssh.PublicKey) *CardKey {
	blob := pub.Marshal()
	for _, c := range a.cardKeys() {
		if bytes.Equal(c.Public.Marshal(), blob) {
			return &c
		}
	}
	return nil
}

// withCards is keys with those smartcards' keys that are not among them.
func (a *loggingAgent) withCards(keys []*sshagent.Key) []*sshagent.Key {
	for _, c := range a.cardKeys() {
		blob := c.Public.Marshal()
		if !slices.ContainsFunc(keys, func(k *sshagent.Key) bool { return bytes.Equal(k.Blob, blob) }) {
			keys = append(keys, &sshagent.Key{Format: c.Public.Type(), Blob: blob, Comment: c.Comment})
		}
	}
	return keys
}

// hardware describes the key fp, if it is in hardware.
func (a *loggingAgent) hardware(fp string) (hw.Info, bool) {
	if k, ok := a.inner.(HardwareKeeper); ok {
		if info, ok := k.Hardware(fp); ok {
			return info, true
		}
	}
	for _, c := range a.cardKeys() {
		if KeyFingerprint(c.Public) == fp {
			return c.Info(), true
		}
	}
	return hw.Info{}, false
}

// signInner signs with the agent's own key, or with a smartcard's. What the
// user is about to be asked for is said to those who watch.
func (a *loggingAgent) signInner(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	fp := KeyFingerprint(key)
	own, _ := a.inner.List()
	c := a.card(key)
	if c == nil || slices.ContainsFunc(own, func(k *sshagent.Key) bool { return KeyFingerprint(k) == fp }) {
		if info, ok := a.hardware(fp); ok {
			a.prompt(info, fp)
		}
		return a.inner.SignWithFlags(key, data, flags)
	}
	s, err := hw.NewSigner(c.Key)
	if err != nil {
		return nil, err
	}
	a.prompt(c.Info(), fp)
	sig, err := SignWithSigner(s, data, flags)
	if err == nil && a.card(key) == nil {
		return nil, ErrVaultLocked // in the meantime, or the card is gone
	}
	return sig, err
}

func (a *loggingAgent) prompt(info hw.Info, fp string) {
	if text := info.Prompt(); text != "" {
		a.hub.Publish(WatchEvent{Kind: WatchTouch, KeyFP: fp, KeyComment: a.comment(fp), Detail: text})
	}
}

// withHardware notes in all which keys are in hardware.
func (a *loggingAgent) withHardware(all map[string]KeyMeta) map[string]KeyMeta {
	list, err := a.inner.List()
	if err != nil {
		return all
	}
	for _, k := range a.withCards(list) {
		fp := KeyFingerprint(k)
		info, ok := a.hardware(fp)
		if !ok {
			continue
		}
		if all == nil {
			all = map[string]KeyMeta{}
		}
		m, known := all[fp]
		if !known {
			m = all[""] // what is so of any key
		}
		m.Hardware = &info
		all[fp] = m
	}
	return all
}

// addHardwareMessage carries an [OpAddHardware] request.
type addHardwareMessage struct {
	PEM      []byte `json:"pem"`
	Comment  string `json:"comment,omitempty"`
	Confirm  bool   `json:"confirm,omitempty"`
	Lifetime uint32 `json:"lifetime,omitempty"`
	Cert     []byte `json:"cert,omitempty"`
}

// addHardware adds a key in hardware through [OpAddHardware], or where the
// agent is not sshush's, the way ssh-add does.
func (s *Session) addHardware(key sshagent.AddedKey, k *hw.Key) error {
	block, err := hw.MarshalPrivateKey(k, "")
	if err != nil {
		return err
	}
	m := addHardwareMessage{PEM: pem.EncodeToMemory(block), Comment: key.Comment, Confirm: key.ConfirmBeforeUse, Lifetime: key.LifetimeSecs}
	if key.Certificate != nil {
		m.Cert = key.Certificate.Marshal()
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = s.Op(OpAddHardware, b)
	if !errors.Is(err, ErrOpUnsupported) || k.Kind != hw.KindFIDO {
		return err
	}
	return s.addSK(key, k.SK)
}

const (
	msgFailure         = 5
	msgSuccess         = 6
	msgAdd             = 17
	msgAddConstrained  = 25
	constrainLifetime  = 1
	constrainConfirm   = 2
	constrainExtension = 255

	constraintSKProvider = "sk-provider@openssh.com"
)

// addSK adds a security key's key to the agent as ssh-add does, on a
// connection of its own: the client of x/crypto cannot.
func (s *Session) addSK(key sshagent.AddedKey, k *openssh.SKKey) error {
	fields, err := k.MarshalFields()
	if err != nil {
		return err
	}
	if key.Certificate != nil {
		var head struct {
			Type string
			Rest []byte `ssh:"rest"`
		}
		_ = ssh.Unmarshal(fields, &head)
		rest := head.Rest
		if head.Type == ssh.KeyAlgoSKECDSA256 {
			var p struct {
				Curve, Point string
				Rest         []byte `ssh:"rest"`
			}
			_ = ssh.Unmarshal(rest, &p)
			rest = p.Rest
		}
		fields = append(ssh.Marshal(struct {
			Type string
			Cert []byte
		}{key.Certificate.Type(), key.Certificate.Marshal()}), rest...)
	}
	msg := append([]byte{msgAdd}, fields...)
	msg = append(msg, ssh.Marshal(struct{ S string }{key.Comment})...)
	if key.LifetimeSecs > 0 {
		msg = binary.BigEndian.AppendUint32(append(msg, constrainLifetime), key.LifetimeSecs)
	}
	if key.ConfirmBeforeUse {
		msg = append(msg, constrainConfirm)
	}
	if key.LifetimeSecs > 0 || key.ConfirmBeforeUse {
		msg[0] = msgAddConstrained
	}
	conn, err := transport.Dial(s.socketPath)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(msg))), msg...)); err != nil {
		return err
	}
	var reply [5]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply[4] != msgSuccess {
		return errors.New("agent: failure")
	}
	return nil
}

// addHardwareOp answers [OpAddHardware].
func (a *loggingAgent) addHardwareOp(payload []byte) []byte {
	var m addHardwareMessage
	if json.Unmarshal(payload, &m) != nil {
		return EncodeOpResponse(StatusBadRequest, nil)
	}
	k, _, ok, err := hw.Parse(m.PEM, nil)
	if !ok || err != nil {
		return EncodeOpResponse(StatusBadRequest, nil)
	}
	key := sshagent.AddedKey{PrivateKey: k, Comment: m.Comment, ConfirmBeforeUse: m.Confirm, LifetimeSecs: m.Lifetime}
	if len(m.Cert) > 0 {
		pub, err := ssh.ParsePublicKey(m.Cert)
		if err != nil {
			return EncodeOpResponse(StatusBadRequest, nil)
		}
		if key.Certificate, ok = pub.(*ssh.Certificate); !ok {
			return EncodeOpResponse(StatusBadRequest, nil)
		}
	}
	err = a.Add(key)
	switch h, _ := a.inner.(HardwareKeeper); {
	case err == nil:
		return OKResponse()
	case h != nil && h.Locked():
		return EncodeOpResponse(StatusLocked, nil)
	case errors.Is(err, hw.ErrUnavailable):
		return EncodeOpResponse(StatusNoDevice, nil)
	}
	return EncodeOpResponse(StatusInternal, nil)
}

// skConn is a connection from which requests to add security keys' keys are
// answered as they are read: [sshagent.ServeAgent] takes none. It reads the
// next request only once it has answered the last, so the answers are in order.
type skConn struct {
	net.Conn
	agent *loggingAgent
	buf   []byte
}

func (c *skConn) Read(p []byte) (int, error) {
	for len(c.buf) == 0 {
		head := make([]byte, 4)
		if _, err := io.ReadFull(c.Conn, head); err != nil {
			return 0, err
		}
		n := binary.BigEndian.Uint32(head)
		if n == 0 || n > maxServedMessage {
			c.buf = head // for ServeAgent to refuse
			break
		}
		// In secure memory: it may be a key being added (see addSecretly).
		body := securemem.New(int(n))
		if _, err := io.ReadFull(c.Conn, body); err != nil {
			securemem.Free(body)
			return 0, err
		}
		reply, handled := c.serveSecretly(body)
		if !handled {
			c.buf = append(head, body...)
			securemem.Free(body)
			break
		}
		err := c.reply(reply)
		securemem.Free(body) // after the reply, which may be part of it
		if err != nil {
			return 0, err
		}
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

// reply writes a reply to a request.
func (c *skConn) reply(b []byte) error {
	if _, err := c.Conn.Write(binary.BigEndian.AppendUint32(nil, uint32(len(b)))); err != nil {
		return err
	}
	_, err := c.Conn.Write(b)
	return err
}

// serveSecretly answers request b itself if it is one ServeAgent is not to
// see, and reports whether it did: adding a security key's key, which it does
// not know, and requests that carry secrets (see addkey.go), which it would
// leave copies of. b is the caller's to free.
func (c *skConn) serveSecretly(b []byte) (reply []byte, handled bool) {
	if reply, handled = c.extendSecretly(b); handled {
		return reply, true
	}
	var err error
	if _, ok, _ := parseSKAdd(b); ok {
		// What a security key's key is parsed into is kept, and slices b:
		// parsed again from a copy. It is a handle, not a private key.
		var key sshagent.AddedKey
		if key, _, err = parseSKAdd(bytes.Clone(b)); err == nil {
			err = c.agent.Add(key)
		}
		handled = true
	}
	if !handled {
		handled, err = c.lockSecretly(b)
	}
	if !handled {
		handled, err = c.addSecretly(b)
	}
	if !handled {
		return nil, false
	}
	if err != nil {
		return []byte{msgFailure}, true
	}
	return []byte{msgSuccess}, true
}

// maxServedMessage is the longest request [sshagent.ServeAgent] takes.
const maxServedMessage = 16 << 20

// parseSKAdd reads a request to add a security key's key. ok is false for any
// other.
func parseSKAdd(b []byte) (key sshagent.AddedKey, ok bool, err error) {
	if b[0] != msgAdd && b[0] != msgAddConstrained {
		return key, false, nil
	}
	var head struct {
		Type string
		Rest []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(b[1:], &head) != nil {
		return key, false, nil
	}
	var sk *openssh.SKKey
	var rest []byte
	switch head.Type {
	case ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256:
		sk, rest, err = openssh.ParseSKFields(b[1:])
	case ssh.CertAlgoSKED25519v01, ssh.CertAlgoSKECDSA256v01:
		sk, key.Certificate, rest, err = openssh.ParseSKCertFields(b[1:])
	default:
		return key, false, nil
	}
	if err != nil {
		return key, true, err
	}
	var c struct {
		Comment string
		Rest    []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(rest, &c); err != nil {
		return key, true, err
	}
	key.PrivateKey, key.Comment = hw.FromSK(sk), c.Comment
	if err := parseConstraints(&key, c.Rest, true); err != nil {
		return key, true, err
	}
	return key, true, nil
}

var (
	_ HardwareKeeper         = (*KDFLockedKeyring)(nil)
	_ sshagent.ExtendedAgent = (*hwKeyring)(nil)
)
